_major_version_ = 2

__all__ = [
    'CanMessage',
    'AddressingMode',
    'TargetAddressType',
    'Address',
    'AsymmetricAddress',
    'TransportLayerLogic',
    'TransportLayer',
    'CanStack',
    'NotifierBasedCanStack',
    'socket',

    'CaptureDecoder',
    'PassiveCaptureDecoder',
    'IsoTpCaptureDecoder',
    'PassiveIsoTpDecoder',
    'CaptureConfig',
    'CaptureFrame',
    'FrameRoute',
    'PartyAddress',
    'party_routes',
    'DecodedMessage',
    'DecodeIssue',
    'DecodeReport',
    'decode_capture',

    'IsoTpError',
    'BlockingSendFailure',
    'BadGeneratorError',
    'BlockingSendTimeout',
    'FlowControlTimeoutError',
    'ConsecutiveFrameTimeoutError',
    'InvalidCanDataError',
    'UnexpectedFlowControlError',
    'UnexpectedConsecutiveFrameError',
    'ReceptionInterruptedWithSingleFrameError',
    'ReceptionInterruptedWithFirstFrameError',
    'WrongSequenceNumberError',
    'UnsupportedWaitFrameError',
    'MaximumWaitFrameReachedError',
    'FrameTooLongError',
    'ChangingInvalidRXDLError',
    'MissingEscapeSequenceError',
    'InvalidCanFdFirstFrameRXDL',
    'OverflowError'
]

from isotp.errors import *
from isotp.can_message import CanMessage
from isotp.address import AddressingMode, TargetAddressType, Address, AsymmetricAddress
from isotp.protocol import TransportLayerLogic, TransportLayer, CanStack, NotifierBasedCanStack
from isotp.tpsock import socket

# The passive capture decoder is a self-contained, standard-library-only
# submodule.  Expose its public names lazily (PEP 562) so that
# ``python -m isotp.capture`` does not trip over the package __init__ importing
# the same submodule before runpy executes it as __main__.
_CAPTURE_EXPORTS = {
    'CaptureDecoder': 'CaptureDecoder',
    'PassiveCaptureDecoder': 'PassiveCaptureDecoder',
    'IsoTpCaptureDecoder': 'IsoTpCaptureDecoder',
    'PassiveIsoTpDecoder': 'PassiveIsoTpDecoder',
    'CaptureConfig': 'CaptureConfig',
    'CaptureFrame': 'CaptureFrame',
    'FrameRoute': 'FrameRoute',
    'PartyAddress': 'PartyAddress',
    'party_routes': 'party_routes',
    'DecodedMessage': 'DecodedMessage',
    'DecodeIssue': 'DecodeIssue',
    'DecodeReport': 'DecodeReport',
    'decode_capture': 'decode_capture',
}


def __getattr__(name):
    if name in _CAPTURE_EXPORTS:
        from isotp import capture as _capture
        return getattr(_capture, _CAPTURE_EXPORTS[name])
    raise AttributeError('module %r has no attribute %r' % (__name__, name))


def __dir__():
    return sorted(list(globals().keys()) + list(_CAPTURE_EXPORTS.keys()))


__version__ = '2.0.7'
__license__ = 'MIT'
__author__ = 'Pier-Yves Lessard'
