"""Trains the RNN C&C model on letters that are labeled benign or c2."""

import argparse
import csv
import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np

from modules.rnn_cc_detection.preprocessing import (
    MODEL_INPUT_LENGTH,
    VOCABULARY,
    encode_letters,
)

DATASET_COLUMNS = {"group", "split", "label", "state"}
SPLIT_NAMES = ("train", "validation", "test")


def read_labeled_examples(
    dataset_path: Path,
) -> dict[str, list[tuple[np.ndarray, int]]]:
    """
    Reads the dataset file and puts every line in the split it is
    labeled with. It refuses datasets where the test split could have
    examples the model already saw in training, because then the test
    result would look better than it really is.

    Parameters:
        dataset_path: tab separated file with the columns group, split,
            label and state. group is the capture the line came from,
            split is train, validation or test, label is benign or c2
            and state has the behavioral letters.

    Returns:
        for each split, a list of (letters converted to numbers, label)
        where label is 1 for c2 and 0 for benign.
    """
    split_of_each_group: dict[str, str] = {}
    # to find the same letters used twice. the key is a hash of the
    # converted letters
    split_and_label_of_each_input: dict[bytes, tuple[str, str]] = {}
    examples_per_split: dict[str, list[tuple[np.ndarray, int]]] = {
        split_name: [] for split_name in SPLIT_NAMES
    }
    with dataset_path.open() as dataset_file:
        reader = csv.DictReader(dataset_file, delimiter="\t")
        if not DATASET_COLUMNS.issubset(reader.fieldnames or []):
            raise ValueError(
                "Training requires group, split, label, state TSV columns; broad Botnet/Malware labels are not C2 labels"
            )
        for line in reader:
            group, split, label = line["group"], line["split"], line["label"]
            if (
                not group
                or split not in examples_per_split
                or label not in {"benign", "c2"}
            ):
                raise ValueError(
                    "Use a capture/session group, explicit split, and benign or c2 label"
                )
            if (
                group in split_of_each_group
                and split_of_each_group[group] != split
            ):
                raise ValueError("Capture group occurs in multiple splits")
            split_of_each_group[group] = split
            encoded_letters = encode_letters(line["state"], encoding_schema=2)[
                0
            ]
            input_hash = hashlib.sha256(encoded_letters.tobytes()).digest()
            if (
                input_hash in split_and_label_of_each_input
                and split_and_label_of_each_input[input_hash] != (split, label)
            ):
                raise ValueError(
                    "Identical encoded input has conflicting labels or occurs in multiple splits"
                )
            split_and_label_of_each_input[input_hash] = (split, label)
            examples_per_split[split].append(
                (encoded_letters, int(label == "c2"))
            )
    return examples_per_split


def load_dataset_splits(
    dataset_path: Path,
) -> dict[str, tuple[np.ndarray, np.ndarray]]:
    """
    Loads the train, validation and test parts of the dataset, and
    makes sure each of them has both benign and c2 examples.

    Parameters:
        dataset_path: the file read by read_labeled_examples().

    Returns:
        for each of "train", "validation" and "test", a tuple of
        (letters converted to numbers, labels).
    """
    examples_per_split = read_labeled_examples(dataset_path)
    if any(
        {label for _, label in examples} != {0, 1}
        for examples in examples_per_split.values()
    ):
        raise ValueError(
            "Each independent split requires benign and confirmed C2 examples"
        )
    return {
        split: (
            np.asarray([encoded_letters for encoded_letters, _ in examples]),
            np.asarray([label for _, label in examples]),
        )
        for split, examples in examples_per_split.items()
    }


def build_model(
    embed_dim: int, units: int, dropout: float, learning_rate: float
) -> Any:
    """
    Builds the RNN that reads the letters of one connection and returns
    a score between 0 (benign) and 1 (c2). The number 0 in the input
    means "no letter here" and is skipped by the model.

    Parameters:
        embed_dim: how many numbers each letter is turned into by the
            first layer.
        units: size of the GRU layer that reads the letters in both
            directions.
        dropout: fraction of values randomly dropped while training, to
            keep the model from memorizing the training set.
        learning_rate: how big each training step of Adam is.

    Returns:
        keras model ready to be trained.
    """
    import tensorflow as tf

    layers = tf.keras.layers
    model = tf.keras.Sequential(
        [
            layers.Input(shape=(MODEL_INPUT_LENGTH, 1), dtype="int32"),
            layers.Reshape((MODEL_INPUT_LENGTH,)),
            # +1 because 0 is kept for "no letter here"
            layers.Embedding(len(VOCABULARY) + 1, embed_dim, mask_zero=True),
            layers.Bidirectional(layers.GRU(units)),
            layers.Dense(24, activation="relu"),
            layers.Dropout(dropout),
            layers.Dense(1, activation="sigmoid"),
        ]
    )
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate),
        loss="binary_crossentropy",
        metrics=["accuracy"],
    )
    return model


def find_best_parameters(
    train_inputs: np.ndarray,
    train_labels: np.ndarray,
    validation_inputs: np.ndarray,
    validation_labels: np.ndarray,
    epochs: int,
    trials: int,
) -> dict[str, Any]:
    """
    Tries several model settings with optuna and returns the ones with
    the lowest loss on the validation split. The test split is never
    used here, so it stays a fair check of the final model.

    Parameters:
        epochs: how many times each tried model goes over the training
            split.
        trials: how many different settings to try.

    Returns:
        the best arguments for build_model().
    """
    import optuna
    import tensorflow as tf

    def get_validation_loss(trial: Any) -> float:
        """
        Trains one model with the settings optuna suggests for this
        trial and returns its loss on the validation split.
        """
        tf.keras.backend.clear_session()
        suggested_parameters = {
            "embed_dim": trial.suggest_categorical("embed_dim", [16, 32, 64]),
            "units": trial.suggest_categorical("units", [8, 16, 32]),
            "dropout": trial.suggest_float("dropout", 0.1, 0.5),
            "learning_rate": trial.suggest_float(
                "learning_rate", 0.0001, 0.01, log=True
            ),
        }
        model = build_model(**suggested_parameters)
        model.fit(
            train_inputs,
            train_labels,
            validation_data=(validation_inputs, validation_labels),
            epochs=epochs,
            batch_size=100,
            verbose=0,
        )
        return float(
            model.evaluate(validation_inputs, validation_labels, verbose=0)[0]
        )

    study = optuna.create_study(direction="minimize")
    study.optimize(get_validation_loss, n_trials=trials)
    return study.best_params


def parse_arguments() -> argparse.Namespace:
    """Reads the command line arguments of this script."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-D", "--dataset-file", type=Path, required=True)
    parser.add_argument("-S", "--model-file", type=Path, required=True)
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument(
        "--trials",
        type=int,
        default=0,
        help="Optional Optuna trials; test data is excluded",
    )
    return parser.parse_args()


def main() -> None:
    """
    Trains the model, checks it once on the test split, and saves it
    together with a json file that says how its letters were converted
    to numbers. Slips needs that json file to use the model.
    """
    args = parse_arguments()
    dataset_splits = load_dataset_splits(args.dataset_file)
    train_inputs, train_labels = dataset_splits["train"]
    validation_inputs, validation_labels = dataset_splits["validation"]
    parameters = {
        "embed_dim": 32,
        "units": 16,
        "dropout": 0.3,
        "learning_rate": 0.001,
    }
    if args.trials:
        parameters = find_best_parameters(
            train_inputs,
            train_labels,
            validation_inputs,
            validation_labels,
            args.epochs,
            args.trials,
        )
    model = build_model(**parameters)
    model.fit(
        train_inputs,
        train_labels,
        validation_data=(validation_inputs, validation_labels),
        epochs=args.epochs,
        batch_size=100,
        verbose=1,
    )
    test_loss_and_accuracy = model.evaluate(*dataset_splits["test"], verbose=0)
    model.save(args.model_file)
    args.model_file.with_suffix(args.model_file.suffix + ".json").write_text(
        json.dumps(
            {
                "encoding_schema": 2,
                "test_loss": float(test_loss_and_accuracy[0]),
                "test_accuracy": float(test_loss_and_accuracy[1]),
                "parameters": parameters,
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
