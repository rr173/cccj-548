"""Compatibility alias module for the passive ISO-TP capture decoder.

The implementation lives in :mod:`isotp.capture`; this module re-exports its
public API so that ``from isotp.decoder import CaptureDecoder`` style entry
points work as well.
"""

from isotp.capture import *  # noqa: F401,F403
from isotp.capture import (  # noqa: F401
    CaptureDecoder,
    PassiveCaptureDecoder,
    IsoTpCaptureDecoder,
    PassiveIsoTpDecoder,
    CaptureConfig,
    CaptureFrame,
    FrameRoute,
    PartyAddress,
    party_routes,
    DecodedMessage,
    DecodeIssue,
    DecodeReport,
    decode_capture,
    main,
)
