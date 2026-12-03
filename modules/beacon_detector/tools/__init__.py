"""Tools to train and check the C2 model of the beaconing module."""

# a repeating connection is only scored as possible C2 when at least this
# fraction of its flows got a reply from the server. the beaconing module
# uses the same number.
MIN_ANSWERED_FRACTION = 0.8
