"""
Turns the behavioral letters of a connection into the numbers the RNN
model reads. Used by both the module and the training script, so they
always convert letters the same way.
"""

import numpy as np

# every letter the model knows. the position of a letter here is the
# number the model sees for it.
VOCABULARY = "abcdefghiABCDEFGHIrstuvwxyzRSTUVWXYZ1234567890,.+*"

# the model was trained on the last 500 letters of each connection
MODEL_INPUT_LENGTH = 500

# these mark how much time passed between two flows, they are not flows
# themselves
TIME_GAP_SYMBOLS = "0,.+*"

# zeek and slips names of a tcp connection that completed its handshake
ESTABLISHED_STATES = {
    "sf",
    "s1",
    "s2",
    "s3",
    "rsto",
    "rstr",
    "established",
}


def encode_letters(
    letters: str,
    max_letters: int = MODEL_INPUT_LENGTH,
    encoding_schema: int = 1,
) -> np.ndarray:
    """
    Converts the newest letters of a connection to numbers, and fills
    the rest with zeros when there are fewer letters than max_letters.

    Parameters:
        letters: the behavioral letters of one connection, including
            the symbols for time gaps.
        max_letters: how many letters the model reads. older letters
            are dropped.
        encoding_schema: 1 is how the model shipped with slips was
            trained, there the letter "a" is also 0, the same number
            used for filling. 2 shifts every letter by one so that 0
            only ever means "no letter here".

    Returns:
        array of shape (1, max_letters, 1), which is what the model
        expects for one connection.
    """
    if encoding_schema not in (1, 2) or max_letters < 1:
        raise ValueError("Unsupported letter encoding schema or length")
    letter_to_number = {
        letter: index + (encoding_schema == 2)
        for index, letter in enumerate(VOCABULARY)
    }
    encoded_letters = np.zeros((1, max_letters, 1), dtype=np.int32)
    encoded_letters[0, : min(max_letters, len(letters)), 0] = [
        letter_to_number[letter] for letter in letters[-max_letters:]
    ]
    return encoded_letters


def count_connections(letters: str) -> int:
    """
    Counts how many flows these letters stand for. Each flow adds one
    letter, plus symbols for the time since the previous flow, and
    those symbols are not counted.
    """
    return sum(
        letter in VOCABULARY and letter not in TIME_GAP_SYMBOLS
        for letter in letters
    )


def is_established(state: str) -> bool:
    """
    Returns True if the given connection state means the TCP connection
    was established. The whole state name has to match, so
    "Not Established" is not accepted just because it contains
    "established".

    Parameters:
        state: the state as zeek wrote it (e.g. SF) or as slips
            interprets it (e.g. Established).
    """
    return str(state).replace(" ", "").lower() in ESTABLISHED_STATES
