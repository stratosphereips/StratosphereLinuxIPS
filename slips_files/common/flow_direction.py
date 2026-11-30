"""Helpers that tell which side started a connection, using Zeek's history."""


def get_zeek_history_in_final_direction(history: str) -> str:
    """
    Rewrites a Zeek history so all its letters match the source and
    destination written in the conn.log line.

    Zeek uses uppercase letters for packets sent by the source and
    lowercase for packets sent by the destination. When Zeek finds out it
    got the two sides wrong, it swaps them and adds a "^" to the history,
    but the letters it wrote before the swap stay as they were.
    This swaps the case of those older letters so the whole history can
    be read the same way.

    Parameters:
        history: the history field of a Zeek conn.log line.

    Returns:
        the same history, "^" marks included, with the older letters fixed.
    """
    if "^" not in history:
        return history
    parts = history.split("^")
    last = len(parts) - 1
    return "^".join(
        part.swapcase() if (last - index) % 2 else part
        for index, part in enumerate(parts)
    )


def is_tcp_initiator_known(proto: str, history: str | None) -> bool:
    """
    Checks that we saw who started a TCP connection.

    Detections that depend on who is the client (e.g. port scans) should
    not trust a connection that Slips only saw the middle or the end of.
    We know who started it when the history has the source's SYN or the
    destination's SYN-ACK.

    Parameters:
        proto: the protocol of the flow, e.g. "tcp" or "udp".
        history: the Zeek history of the flow. None when the flow doesn't
            come from Zeek.

    Returns:
        True if the source in the flow can be trusted as the side that
        started the connection. Always True for flows that are not TCP
        or have no Zeek history, so they are handled as before.
    """
    if proto.lower() != "tcp" or history is None:
        return True
    if not isinstance(history, str):
        return False
    history = get_zeek_history_in_final_direction(history)
    return "S" in history or "h" in history
