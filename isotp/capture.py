"""
Passive ISO-TP (ISO 15765-2) binary capture decoder.

This module implements a *passive* decoder for CAN captures that contain both
sides of an ISO-TP conversation.  Unlike :class:`isotp.protocol.TransportLayer`
in ``listen_mode`` (which reassembles whatever data frames it sees), this
decoder performs a strict *permission audit*:

* Every configured frame address is bound to exactly one ``(session, direction)``.
* Single frames are delivered immediately.
* Multi-frame transfers are reassembled from the declared first-frame length and
  validated consecutive-frame sequence numbers (including 4-bit wrap-around and
  legal padding).
* A multi-frame transfer is only delivered when the capture contains a reverse
  direction Flow Control frame that actually authorised all consumed consecutive
  frames, following the Continue-To-Send / Wait / Overflow and block-quota rules
  of the task specification.
* Malformed frames and protocol violations are reported as
  :class:`DecodeIssue` events (with the 1-based input index and any determinable
  transfer attribution); the decoder keeps processing later frames.
* Large partial payloads are spooled to temporary files so that many
  interleaved multi-megabyte transfers do not have to reside in RAM at once.

The decoder never transmits anything on the bus.

Entry points
------------
* :class:`CaptureDecoder` -- feed frames one by one with :meth:`feed_frame`
  (or :meth:`feed`) and collect :class:`DecodedMessage` / :class:`DecodeIssue`
  events from the return value.  Call :meth:`finish` at end of capture to obtain
  end-of-capture errors for transfers that were never completed.
* :func:`decode_capture` -- one-shot convenience for small captures.
* ``python -m isotp.capture`` -- process entry with JSON-lines (or compact
  binary) frame input and JSON-lines event output.  See ``main()`` /
  ``--help`` and the configuration schema in ``main``.

The module only depends on the Python standard library.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import struct
import sys
import tempfile
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

__all__ = [
    'CAPTURE_PROTOCOL_VERSION',
    'NORMAL_ADDRESSING',
    'EXTENDED_ADDRESSING',
    'STANDARD_ID',
    'EXTENDED_ID',
    'PCI_SINGLE_FRAME',
    'PCI_FIRST_FRAME',
    'PCI_CONSECUTIVE_FRAME',
    'PCI_FLOW_CONTROL',
    'FLOW_CTS',
    'FLOW_WAIT',
    'FLOW_OVERFLOW',
    'FrameRoute',
    'PartyAddress',
    'party_routes',
    'CaptureFrame',
    'CaptureConfig',
    'DecodedMessage',
    'DecodeIssue',
    'DecodeReport',
    'CaptureDecoder',
    'PassiveCaptureDecoder',
    'IsoTpCaptureDecoder',
    'PassiveIsoTpDecoder',
    'decode_capture',
    'frames_from_jsonl',
    'iter_binary_frames',
    'write_binary_frame',
    'event_to_json',
    'main',
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CAPTURE_PROTOCOL_VERSION = 1

#: ISO-TP PCI high nibble values.
PCI_SINGLE_FRAME = 0
PCI_FIRST_FRAME = 1
PCI_CONSECUTIVE_FRAME = 2
PCI_FLOW_CONTROL = 3

#: Flow Control status nibbles.
FLOW_CTS = 0
FLOW_WAIT = 1
FLOW_OVERFLOW = 2

#: Addressing modes (location of the ISO-TP address extension byte).
NORMAL_ADDRESSING = 'normal'
EXTENDED_ADDRESSING = 'extended'

#: Arbitration identifier width.
STANDARD_ID = 'standard'   # 11-bit
EXTENDED_ID = 'extended'  # 29-bit

#: Assembly states of a data-direction transfer.
_STATE_WAIT_FC = 0          # No usable grant right now (after FF / quota spent)
_STATE_GRANT_FINITE = 1    # CTS with block size > 0, quota remaining
_STATE_GRANT_UNLIMITED = 2  # CTS with block size == 0

#: Payloads smaller than this stay in memory; larger ones spool to disk.
DEFAULT_SPILL_THRESHOLD = 64 * 1024

#: Maximum CAN/CAN-FD data length we accept while parsing.
MAX_CAN_DATA_LEN = 64


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

def _parse_id_type_value(value: Union[str, int, bool]) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value in (29, 1)  # 29-bit ID, or truthy 1 as "extended"
    text = str(value).strip().lower()
    if text in ('extended', 'ext', '29', '29bit', '29-bit', 'extended_id',
                'extended-id', 'true', '1'):
        return True
    if text in ('standard', 'std', '11', '11bit', '11-bit', 'standard_id',
                'false', '0'):
        return False
    raise ValueError('Unknown arbitration ID type: %r' % (value,))


def _normalize_id_type(is_extended_id: Optional[Union[bool, str, int]] = None,
                       extended_id: Optional[Union[bool, str, int]] = None,
                       id_type: Union[str, int, bool, None] = None) -> bool:
    """Normalise the various spellings of the CAN arbitration ID width."""
    if is_extended_id is not None:
        return _parse_id_type_value(is_extended_id)
    if extended_id is not None:
        return _parse_id_type_value(extended_id)
    if id_type is not None:
        return _parse_id_type_value(id_type)
    return False


def _normalize_addressing(addressing: Union[str, int, None]) -> str:
    if addressing is None:
        return NORMAL_ADDRESSING
    if isinstance(addressing, int):
        # python-can-isotp AddressingMode enum values 3/4 are extended.
        if addressing in (3, 4, 5, 6):
            return EXTENDED_ADDRESSING
        return NORMAL_ADDRESSING
    text = str(addressing).strip().lower()
    if text in ('extended', 'ext', 'extended_addressing', 'extended-addressing', 'extended addressing'):
        return EXTENDED_ADDRESSING
    if text in ('normal', 'norm', 'normal_addressing', 'normal-addressing', 'normal addressing'):
        return NORMAL_ADDRESSING
    raise ValueError('Unknown addressing mode: %r' % (addressing,))


@dataclasses.dataclass(frozen=True)
class FrameRoute:
    """
    One configured frame address and the single session/direction it belongs to.

    The lookup key for a CAN frame is
    ``(channel, arbitration_id, is_extended_id)`` and, for extended addressing,
    the first data byte (the address extension byte).

    :param channel: Logical channel name (two channels may reuse IDs).
    :param arbitration_id: CAN arbitration ID.
    :param session: Stable session identifier; the two directions of one
        physical communication pair share the same ``session``.
    :param direction: Stable direction label, e.g. ``'tester->ecu'``.
    :param is_extended_id: True for a 29-bit arbitration ID, False for 11-bit.
    :param addressing: ``'normal'`` (PCI starts at data byte 0) or
        ``'extended'`` (data byte 0 is the address extension, PCI starts at
        data byte 1).
    :param address_byte: Address extension byte for extended addressing;
        ignored (must be None) for normal addressing.
    :param peer_direction: Explicit label of the reverse direction of the same
        session.  When omitted and exactly two distinct directions are
        configured for ``(channel, session)`` they are paired automatically.
    :param max_message_length: Optional per-route declared-length cap,
        overriding the decoder-wide ``max_message_length``.
    """

    channel: str
    arbitration_id: int
    session: str
    direction: str
    is_extended_id: bool = False
    addressing: str = NORMAL_ADDRESSING
    address_byte: Optional[int] = None
    peer_direction: Optional[str] = None
    max_message_length: Optional[int] = None

    def __post_init__(self) -> None:
        if not isinstance(self.channel, str) or not self.channel:
            raise ValueError('FrameRoute.channel must be a non-empty string')
        if not isinstance(self.session, str) or not self.session:
            raise ValueError('FrameRoute.session must be a non-empty string')
        if not isinstance(self.direction, str) or not self.direction:
            raise ValueError('FrameRoute.direction must be a non-empty string')
        if not isinstance(self.arbitration_id, int) or isinstance(self.arbitration_id, bool):
            raise ValueError('FrameRoute.arbitration_id must be an int')
        if self.is_extended_id:
            if not (0 <= self.arbitration_id <= 0x1FFFFFFF):
                raise ValueError('29-bit arbitration ID out of range: 0x%X' % self.arbitration_id)
        else:
            if not (0 <= self.arbitration_id <= 0x7FF):
                raise ValueError('11-bit arbitration ID out of range: 0x%X' % self.arbitration_id)
        object.__setattr__(self, 'addressing', _normalize_addressing(self.addressing))
        if self.addressing == EXTENDED_ADDRESSING:
            if self.address_byte is None:
                raise ValueError('Extended addressing route requires address_byte')
            if not (0 <= int(self.address_byte) <= 0xFF):
                raise ValueError('address_byte must be in 0..255')
            object.__setattr__(self, 'address_byte', int(self.address_byte))
        else:
            if self.address_byte is not None:
                raise ValueError('address_byte is only valid with extended addressing')
        if self.max_message_length is not None and (
                not isinstance(self.max_message_length, int)
                or isinstance(self.max_message_length, bool)
                or self.max_message_length <= 0):
            raise ValueError('max_message_length must be a positive int or None')

    @property
    def base_key(self) -> Tuple[str, int, bool]:
        return (self.channel, self.arbitration_id, self.is_extended_id)

    @property
    def frame_key(self) -> Tuple[Any, ...]:
        if self.addressing == EXTENDED_ADDRESSING:
            return (self.channel, self.arbitration_id, self.is_extended_id, self.address_byte)
        return (self.channel, self.arbitration_id, self.is_extended_id)

    @property
    def state_key(self) -> Tuple[str, str, str]:
        """Logical key of the data-transfer state for this direction."""
        return (self.channel, self.session, self.direction)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> 'FrameRoute':
        arb = d.get('arbitration_id', d.get('arb_id', d.get('id', d.get('can_id'))))
        if arb is None:
            raise ValueError('FrameRoute config requires arbitration_id')
        return cls(
            channel=d['channel'],
            arbitration_id=int(arb),
            session=d['session'],
            direction=d['direction'],
            is_extended_id=_normalize_id_type(
                d.get('is_extended_id', d.get('extended_id', d.get('ext'))),
                d.get('extended_id'), d.get('id_type', d.get('id_width'))),
            addressing=_normalize_addressing(d.get('addressing', d.get('addr_mode', NORMAL_ADDRESSING))),
            address_byte=d.get('address_byte', d.get('addr', d.get('ae'))),
            peer_direction=d.get('peer_direction', d.get('reverse_direction')),
            max_message_length=d.get('max_message_length', d.get('max_length')),
        )

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class PartyAddress:
    """
    Physical frame address of one communication party on a channel.

    Convenience value object used with :func:`party_routes` to declare the two
    parties of one ISO-TP session.
    """

    arbitration_id: int
    is_extended_id: bool = False
    addressing: str = NORMAL_ADDRESSING
    address_byte: Optional[int] = None
    max_message_length: Optional[int] = None

    @classmethod
    def coerce(cls, value: Union['PartyAddress', FrameRoute, Mapping[str, Any],
                                 Tuple[int, ...]]) -> 'PartyAddress':
        if isinstance(value, PartyAddress):
            return value
        if isinstance(value, FrameRoute):
            return cls(value.arbitration_id, value.is_extended_id,
                       value.addressing, value.address_byte,
                       value.max_message_length)
        if isinstance(value, Mapping):
            return cls(
                arbitration_id=int(value.get('arbitration_id', value.get('id'))),
                is_extended_id=_normalize_id_type(
                    value.get('is_extended_id', value.get('extended_id', value.get('ext'))),
                    value.get('extended_id'), value.get('id_type')),
                addressing=_normalize_addressing(value.get('addressing', NORMAL_ADDRESSING)),
                address_byte=value.get('address_byte', value.get('addr')),
                max_message_length=value.get('max_message_length', value.get('max_length')))
        if isinstance(value, (tuple, list)):
            return cls(
                arbitration_id=int(value[0]),
                is_extended_id=_normalize_id_type(id_type=value[1]) if len(value) > 1 else False,
                addressing=_normalize_addressing(value[2]) if len(value) > 2 else NORMAL_ADDRESSING,
                address_byte=value[3] if len(value) > 3 else None)
        raise TypeError('Unsupported PartyAddress: %r' % (value,))


def party_routes(channel: str,
                 session: str,
                 party_a: Union[PartyAddress, Mapping[str, Any], Tuple[Any, ...]],
                 party_b: Union[PartyAddress, Mapping[str, Any], Tuple[Any, ...]],
                 direction_a: str = 'a_to_b',
                 direction_b: str = 'b_to_a') -> List[FrameRoute]:
    """
    Build the two reverse-direction :class:`FrameRoute` bindings for the two
    physical parties of one session on one channel.

    Party A's frames (its transmitted data and, for the reverse transfer, its
    Flow Control) are labelled ``direction_a``; party B's are labelled
    ``direction_b``.  The routes declare each other as ``peer_direction`` so
    that a control frame on one address audits the transfer in the reverse
    direction.
    """
    a = PartyAddress.coerce(party_a)
    b = PartyAddress.coerce(party_b)
    return [
        FrameRoute(channel=channel, arbitration_id=a.arbitration_id, session=session,
                   direction=direction_a, is_extended_id=a.is_extended_id,
                   addressing=a.addressing, address_byte=a.address_byte,
                   peer_direction=direction_b,
                   max_message_length=a.max_message_length),
        FrameRoute(channel=channel, arbitration_id=b.arbitration_id, session=session,
                   direction=direction_b, is_extended_id=b.is_extended_id,
                   addressing=b.addressing, address_byte=b.address_byte,
                   peer_direction=direction_a,
                   max_message_length=b.max_message_length),
    ]


@dataclasses.dataclass(frozen=True)
class CaptureFrame:
    """One CAN data frame as supplied by the caller, in capture order."""

    channel: str
    arbitration_id: int
    data: bytes
    is_extended_id: bool = False
    is_fd: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.channel, str) or not self.channel:
            raise ValueError('CaptureFrame.channel must be a non-empty string')
        if not isinstance(self.arbitration_id, int) or isinstance(self.arbitration_id, bool):
            raise ValueError('CaptureFrame.arbitration_id must be an int')
        if isinstance(self.data, str):
            object.__setattr__(self, 'data', bytes.fromhex(self.data))
        elif not isinstance(self.data, (bytes, bytearray, memoryview)):
            raise TypeError('CaptureFrame.data must be bytes-like or a hex string')
        else:
            object.__setattr__(self, 'data', bytes(self.data))
        if len(self.data) > MAX_CAN_DATA_LEN:
            raise ValueError('CAN data field longer than 64 bytes')

    @classmethod
    def coerce(cls, frame: Any, channel: Optional[str] = None) -> 'CaptureFrame':
        """Coerce a :class:`CaptureFrame`, dict, tuple or ``CanMessage``."""
        if isinstance(frame, CaptureFrame):
            return frame
        # Duck-typed isotp.can_message.CanMessage (or any similar object).
        if hasattr(frame, 'arbitration_id') and hasattr(frame, 'data') and not isinstance(frame, (dict, tuple, list)):
            ch = channel if channel is not None else getattr(frame, 'channel', None)
            if ch is None:
                raise ValueError('A channel is required for a CanMessage-like frame')
            return cls(
                channel=str(ch),
                arbitration_id=int(frame.arbitration_id),
                data=bytes(frame.data),
                is_extended_id=bool(getattr(frame, 'is_extended_id', getattr(frame, 'extended_id', False))),
                is_fd=bool(getattr(frame, 'is_fd', False)),
            )
        if isinstance(frame, Mapping):
            d = frame
            ch = d.get('channel', channel)
            if ch is None:
                raise ValueError('Frame dict requires a channel')
            data = d.get('data', b'')
            if isinstance(data, str):
                data = bytes.fromhex(data)
            elif isinstance(data, (list, tuple)):
                data = bytes(int(b) & 0xFF for b in data)
            return cls(
                channel=str(ch),
                arbitration_id=int(d['arbitration_id']),
                data=bytes(data),
                is_extended_id=_normalize_id_type(
                    d.get('is_extended_id'), d.get('extended_id'), d.get('id_type')),
                is_fd=bool(d.get('is_fd', d.get('fd', False))),
            )
        if isinstance(frame, (tuple, list)):
            if len(frame) < 3:
                raise ValueError('Frame tuple must be (channel, arbitration_id, data[, ext][, fd])')
            ch, arb, data = frame[0], frame[1], frame[2]
            ext = frame[3] if len(frame) > 3 else False
            fd = frame[4] if len(frame) > 4 else False
            if isinstance(data, str):
                data = bytes.fromhex(data)
            elif isinstance(data, (list, tuple)):
                data = bytes(int(b) & 0xFF for b in data)
            return cls(str(ch), int(arb), bytes(data),
                       _normalize_id_type(id_type=ext),
                       bool(fd))
        raise TypeError('Unsupported frame input: %r' % type(frame))


@dataclasses.dataclass(frozen=True)
class CaptureConfig:
    """Decoder configuration (also loadable from a JSON document)."""

    routes: List[FrameRoute] = dataclasses.field(default_factory=list)
    max_message_length: Optional[int] = None
    tmpdir: Optional[str] = None
    spill_threshold: int = DEFAULT_SPILL_THRESHOLD
    report_unknown_session: bool = True
    event_handler: Optional[Callable[['Event'], None]] = None

    def __post_init__(self) -> None:
        if self.max_message_length is not None and (
                not isinstance(self.max_message_length, int)
                or isinstance(self.max_message_length, bool)
                or self.max_message_length <= 0):
            raise ValueError('max_message_length must be a positive int or None')
        if not isinstance(self.spill_threshold, int) or self.spill_threshold < 0:
            raise ValueError('spill_threshold must be a non-negative int')

    @classmethod
    def from_dict(cls, d: Mapping[str, Any],
                  event_handler: Optional[Callable[['Event'], None]] = None) -> 'CaptureConfig':
        routes = [FrameRoute.from_dict(r) for r in d.get('routes', d.get('endpoints', []))]
        max_len = d.get('max_message_length', d.get('max_length'))
        return cls(
            routes=routes,
            max_message_length=max_len,
            tmpdir=d.get('tmpdir', d.get('temp_dir')),
            spill_threshold=int(d.get('spill_threshold', DEFAULT_SPILL_THRESHOLD)),
            report_unknown_session=bool(d.get('report_unknown_session', True)),
            event_handler=event_handler,
        )


@dataclasses.dataclass(frozen=True)
class DecodedMessage:
    """
    A fully collected *and* permission-audited ISO-TP message.

    All indices are 1-based positions in the sequence of frames supplied to the
    decoder.

    :param channel: Configured logical channel.
    :param session: Session identifier from the matching route.
    :param direction: Data direction label from the matching route.
    :param first_index: Input index of the head data frame (Single Frame itself
        or the First Frame).
    :param last_index: Input index of the tail data frame (the Single Frame or
        the last Consecutive Frame).
    :param payload: Exactly the declared payload bytes (padding stripped).
    :param cts_indices: Input indices of the reverse-direction Continue-To-Send
        Flow Control frames that actually authorised at least one delivered
        consecutive frame, in capture order.
    :param length: Declared payload length.
    :param frame_count: Number of data frames forming the message (1 for SF).
    """

    channel: str
    session: str
    direction: str
    first_index: int
    last_index: int
    payload: bytes
    cts_indices: Tuple[int, ...] = ()
    length: Optional[int] = None
    frame_count: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, 'payload', bytes(self.payload))
        object.__setattr__(self, 'cts_indices', tuple(int(i) for i in self.cts_indices))
        if self.length is None:
            object.__setattr__(self, 'length', len(self.payload))

    # -- Friendly aliases for the head/tail indices ------------------------
    @property
    def head_index(self) -> int:
        return self.first_index

    @property
    def tail_index(self) -> int:
        return self.last_index

    @property
    def first_frame_index(self) -> int:
        return self.first_index

    @property
    def last_frame_index(self) -> int:
        return self.last_index

    @property
    def cts_frame_indices(self) -> Tuple[int, ...]:
        return self.cts_indices

    @property
    def granted_cts_indices(self) -> Tuple[int, ...]:
        return self.cts_indices

    @property
    def ctp_indices(self) -> Tuple[int, ...]:
        return self.cts_indices

    def to_dict(self, encoding: str = 'base64') -> Dict[str, Any]:
        if encoding == 'base64':
            payload_field: Any = base64.b64encode(self.payload).decode('ascii')
            payload_key = 'payload_b64'
        elif encoding == 'hex':
            payload_field = self.payload.hex()
            payload_key = 'payload_hex'
        elif encoding == 'bytes':
            payload_field = list(self.payload)
            payload_key = 'payload'
        else:
            raise ValueError('Unknown payload encoding %r' % encoding)
        return {
            'event': 'message',
            'channel': self.channel,
            'session': self.session,
            'direction': self.direction,
            'first_index': self.first_index,
            'last_index': self.last_index,
            'head_index': self.first_index,
            'tail_index': self.last_index,
            'length': self.length,
            'frame_count': self.frame_count,
            'cts_indices': list(self.cts_indices),
            payload_key: payload_field,
        }


@dataclasses.dataclass(frozen=True)
class DecodeIssue:
    """
    A reported decoding/protocol problem.  The decoder never raises these for
    bad frames; they are delivered as events so the same decoder object keeps
    processing later frames.

    :param index: Primary 1-based input index the report is anchored to.  For
        end-of-capture incomplete transfers this is the First Frame index (as
        required by the specification).
    :param code: Machine-readable reason code.
    :param reason: Human-readable explanation.
    :param channel/session/direction: Determinable transfer attribution
        (``direction`` is the attributed *data* direction when a transfer is
        involved).
    :param first_index: First Frame index of the attributed transfer, if any.
    :param details: Extra structured information (expected/actual sequence
        numbers, granted block size, ...).
    """

    index: int
    code: str
    reason: str
    channel: Optional[str] = None
    session: Optional[str] = None
    direction: Optional[str] = None
    first_index: Optional[int] = None
    details: Dict[str, Any] = dataclasses.field(default_factory=dict)

    @property
    def transfer_first_index(self) -> Optional[int]:
        return self.first_index

    @property
    def message(self) -> str:
        return self.reason

    def to_dict(self) -> Dict[str, Any]:
        return {
            'event': 'error',
            'index': self.index,
            'code': self.code,
            'reason': self.reason,
            'channel': self.channel,
            'session': self.session,
            'direction': self.direction,
            'first_index': self.first_index,
            'transfer_first_index': self.first_index,
            'details': dict(self.details),
        }


#: Union of the events returned by ``feed*``.
Event = Union[DecodedMessage, DecodeIssue]


@dataclasses.dataclass
class DecodeReport:
    """Result of a one-shot :func:`decode_capture` run."""

    messages: List[DecodedMessage] = dataclasses.field(default_factory=list)
    issues: List[DecodeIssue] = dataclasses.field(default_factory=list)
    frames_fed: int = 0

    def __iter__(self) -> Iterator[Event]:
        return iter(self.messages + self.issues)


# ---------------------------------------------------------------------------
# Internal parsed PDU
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class _Pdu:
    kind: int
    length: Optional[int] = None
    payload: bytes = b''
    pci_len: int = 1
    escape: bool = False
    sn: Optional[int] = None
    flow_status: Optional[int] = None
    blocksize: Optional[int] = None
    stmin: Optional[int] = None


class _FrameParseError(Exception):
    def __init__(self, code: str, reason: str, *, pci_kind: Optional[int] = None):
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.pci_kind = pci_kind


def _parse_pdu(data: bytes, prefix: int) -> _Pdu:
    """
    Parse the ISO-TP PCI of one routed frame.

    ``prefix`` is the number of leading addressing bytes (1 for extended
    addressing, 0 for normal).  Raises :class:`_FrameParseError` for truncated
    or reserved encodings.
    """
    if len(data) < prefix + 1:
        raise _FrameParseError(
            'empty_pci', 'Frame has no ISO-TP PCI byte after the addressing prefix',
            pci_kind=None)
    p = data[prefix:]
    b0 = p[0]
    kind = (b0 >> 4) & 0x0F
    if kind > PCI_FLOW_CONTROL:
        raise _FrameParseError(
            'unknown_frame_type',
            'Unknown ISO-TP frame type nibble 0x%X in PCI byte 0x%02X' % (kind, b0),
            pci_kind=kind)

    if kind == PCI_SINGLE_FRAME:
        low = b0 & 0x0F
        if low != 0:
            length = low
            if length > len(p) - 1:
                raise _FrameParseError(
                    'truncated_single_frame_length',
                    'Single Frame declares %d payload byte(s) but only %d byte(s) '
                    'follow the 1-byte PCI' % (length, len(p) - 1),
                    pci_kind=kind)
            return _Pdu(kind=kind, length=length, payload=bytes(p[1:1 + length]), pci_len=1)
        # Escape form: 0x00 <length> ...  (CAN FD extended single frame)
        if len(p) < 2:
            raise _FrameParseError(
                'truncated_single_frame_length',
                'CAN-FD/escape Single Frame needs a second PCI length byte',
                pci_kind=kind)
        length = p[1]
        if length == 0:
            raise _FrameParseError(
                'invalid_single_frame_length', 'Single Frame declares length 0',
                pci_kind=kind)
        if length > len(p) - 2:
            raise _FrameParseError(
                'truncated_single_frame_length',
                'Escape Single Frame declares %d payload byte(s) but only %d byte(s) '
                'follow the 2-byte PCI' % (length, len(p) - 2),
                pci_kind=kind)
        return _Pdu(kind=kind, length=length, payload=bytes(p[2:2 + length]),
                    pci_len=2, escape=True)

    if kind == PCI_FIRST_FRAME:
        if len(p) < 2:
            raise _FrameParseError(
                'truncated_first_frame_length',
                'First Frame length field is truncated: need at least 2 PCI bytes, '
                'got %d' % len(p),
                pci_kind=kind)
        placeholder = ((b0 & 0x0F) << 8) | p[1]
        if placeholder != 0:
            return _Pdu(kind=kind, length=placeholder, payload=bytes(p[2:]), pci_len=2)
        # 32-bit length escape: 0x10 0x00 LL LL LL LL
        if len(p) < 6:
            raise _FrameParseError(
                'truncated_first_frame_length',
                '32-bit First Frame length escape is truncated: need 6 PCI bytes, '
                'got %d' % len(p),
                pci_kind=kind)
        length = int.from_bytes(p[2:6], 'big', signed=False)
        if length == 0:
            raise _FrameParseError(
                'invalid_first_frame_length', 'First Frame declares length 0',
                pci_kind=kind)
        return _Pdu(kind=kind, length=length, payload=bytes(p[6:]), pci_len=6, escape=True)

    if kind == PCI_CONSECUTIVE_FRAME:
        return _Pdu(kind=kind, sn=b0 & 0x0F, payload=bytes(p[1:]), pci_len=1)

    # Flow Control
    if len(p) < 3:
        raise _FrameParseError(
            'truncated_flow_control',
            'Flow Control frame is truncated: need 3 PCI bytes (FS, BS, STmin), '
            'got %d' % len(p),
            pci_kind=kind)
    fs = b0 & 0x0F
    if fs > FLOW_OVERFLOW:
        raise _FrameParseError(
            'unknown_flow_status',
            'Unknown Flow Control status nibble %d' % fs,
            pci_kind=kind)
    return _Pdu(kind=kind, flow_status=fs, blocksize=p[1], stmin=p[2], pci_len=3)

    raise _FrameParseError('unknown_frame_type', 'Unreachable', pci_kind=kind)  # pragma: no cover


# ---------------------------------------------------------------------------
# Spooling payload sink -- keeps multi-megabyte assemblies off the heap
# ---------------------------------------------------------------------------

class _PayloadSink:
    """Accumulates one transfer payload; spills to a temp file past threshold."""

    __slots__ = ('_buf', '_fh', '_path', '_tmpdir', 'received', '_threshold')

    def __init__(self, tmpdir: str, threshold: int):
        self._buf = bytearray()
        self._fh: Optional[Any] = None
        self._path: Optional[str] = None
        self._tmpdir = tmpdir
        self.received = 0
        self._threshold = max(0, int(threshold))

    def _ensure_spilled(self) -> None:
        if self._fh is not None:
            return
        fd, path = tempfile.mkstemp(prefix='isotp-msg-', suffix='.bin', dir=self._tmpdir)
        self._path = path
        self._fh = os.fdopen(fd, 'w+b', buffering=8192)
        if self._buf:
            self._fh.write(bytes(self._buf))
            self._buf.clear()

    def write(self, chunk: bytes) -> None:
        if not chunk:
            return
        self.received += len(chunk)
        if self._fh is not None:
            self._fh.write(chunk)
            return
        self._buf.extend(chunk)
        if len(self._buf) >= self._threshold and self._threshold > 0:
            self._ensure_spilled()

    def read_all(self) -> bytes:
        if self._fh is None:
            return bytes(self._buf)
        self._fh.flush()
        self._fh.seek(0)
        try:
            return self._fh.read()
        finally:
            self._fh.seek(0)

    def discard(self) -> None:
        fh = self._fh
        path = self._path
        self._fh = None
        self._path = None
        self._buf = bytearray()
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        if path is not None:
            try:
                os.unlink(path)
            except OSError:
                pass

    def close(self) -> None:
        self.discard()

    def __del__(self) -> None:  # pragma: no cover - best-effort cleanup
        try:
            self.discard()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Active transfer state
# ---------------------------------------------------------------------------

class _Transfer:
    __slots__ = ('route', 'first_index', 'length', 'sink', 'received',
                 'expected_sn', 'state', 'quota_remaining', 'active_cts_index',
                 'cts_indices', '_cts_seen', 'last_index', 'cf_count',
                 'wait_count', 'last_wait_index')

    def __init__(self, route: FrameRoute, first_index: int, length: int,
                 tmpdir: Optional[str], spill_threshold: int):
        self.route = route
        self.first_index = first_index
        self.length = length
        self.sink = _PayloadSink(tmpdir, spill_threshold)
        self.received = 0
        self.expected_sn = 1  # First Consecutive Frame after an FF is SN 1
        self.state = _STATE_WAIT_FC
        self.quota_remaining: Optional[int] = 0
        self.active_cts_index: Optional[int] = None
        self.cts_indices: List[int] = []
        self._cts_seen: set = set()
        self.last_index = first_index
        self.cf_count = 0
        self.wait_count = 0
        self.last_wait_index: Optional[int] = None

    def note_cts_used(self, index: int) -> None:
        if index not in self._cts_seen:
            self._cts_seen.add(index)
            self.cts_indices.append(index)

    def discard(self) -> None:
        self.sink.discard()


# ---------------------------------------------------------------------------
# Decoder
# ---------------------------------------------------------------------------

class CaptureDecoder:
    """
    Passive ISO-TP capture decoder with strict Flow-Control permission audit.

    Construct with a list of :class:`FrameRoute` objects (or a
    :class:`CaptureConfig` / mapping).  Then feed frames in capture order with
    :meth:`feed_frame`; each call returns the events produced by that frame
    (zero or more :class:`DecodedMessage` and :class:`DecodeIssue`).  Call
    :meth:`finish` after the last frame to report transfers still incomplete.

    The decoder object survives malformed frames and keeps decoding subsequent
    legal frames.  It never sends CAN frames.

    Example
    -------
    >>> routes = [
    ...     FrameRoute('can0', 0x701, 'diag', 'tester->ecu'),
    ...     FrameRoute('can0', 0x702, 'diag', 'ecu->tester'),
    ... ]
    >>> dec = CaptureDecoder(routes)
    >>> events = dec.feed_frame('can0', 0x701, bytes.fromhex('1014' + '00'*6))
    >>> events = dec.feed_frame('can0', 0x702, bytes.fromhex('300000'))
    >>> events = dec.feed_frame('can0', 0x701, bytes.fromhex('21' + '00'*7))
    >>> events = dec.feed_frame('can0', 0x701, bytes.fromhex('22' + '00'*7))
    >>> messages = [e for e in events if isinstance(e, DecodedMessage)]
    >>> len(messages)
    1
    """

    def __init__(self,
                 routes: Union[Sequence[FrameRoute], CaptureConfig, Mapping[str, Any], None] = None,
                 *,
                 max_message_length: Optional[int] = None,
                 tmpdir: Optional[str] = None,
                 spill_threshold: int = DEFAULT_SPILL_THRESHOLD,
                 report_unknown_session: bool = True,
                 event_handler: Optional[Callable[[Event], None]] = None):
        if isinstance(routes, CaptureConfig):
            cfg = routes
            route_list = list(cfg.routes)
            max_message_length = cfg.max_message_length if max_message_length is None else max_message_length
            tmpdir = cfg.tmpdir if tmpdir is None else tmpdir
            spill_threshold = cfg.spill_threshold
            report_unknown_session = cfg.report_unknown_session
            event_handler = cfg.event_handler if event_handler is None else event_handler
        elif isinstance(routes, Mapping):
            cfg = CaptureConfig.from_dict(routes, event_handler=event_handler)
            route_list = list(cfg.routes)
            if max_message_length is None:
                max_message_length = cfg.max_message_length
            if tmpdir is None:
                tmpdir = cfg.tmpdir
            spill_threshold = cfg.spill_threshold
            report_unknown_session = cfg.report_unknown_session
            event_handler = cfg.event_handler
        elif routes is None:
            route_list = []
        else:
            route_list = list(routes)

        self._routes: List[FrameRoute] = []
        self._normal_routes: Dict[Tuple[str, int, bool], FrameRoute] = {}
        self._extended_routes: Dict[Tuple[str, int, bool], Dict[int, FrameRoute]] = {}
        self._peer: Dict[Tuple[str, str, str], Tuple[str, str, str]] = {}

        self.max_message_length = max_message_length
        self.tmpdir = tmpdir
        self.spill_threshold = spill_threshold
        self.report_unknown_session = report_unknown_session
        self.event_handler = event_handler

        self._states: Dict[Tuple[str, str, str], _Transfer] = {}
        self._auto_index = 0
        self._finished = False
        self._tmp_dir: Optional[str] = tmpdir
        self._tmp_dir_owned: bool = tmpdir is None

        # Statistics (small counters only; payloads are never retained).
        self.frames_fed = 0
        self.frames_ignored = 0
        self.messages_delivered = 0
        self.issues_reported = 0
        self.payload_bytes_delivered = 0

        for route in route_list:
            self.add_route(route)
        self._build_peer_map(strict=True)

    def _temp_dir(self) -> str:
        """Return the shared spool directory, creating it on first use."""
        if self._tmp_dir is None:
            self._tmp_dir = tempfile.mkdtemp(prefix='isotp-capture-')
            self._tmp_dir_owned = True
        elif not os.path.isdir(self._tmp_dir):
            os.makedirs(self._tmp_dir, exist_ok=True)
        return self._tmp_dir

    # -- construction / configuration -------------------------------------

    @classmethod
    def from_config(cls, config: Union[CaptureConfig, Mapping[str, Any]]) -> 'CaptureDecoder':
        if isinstance(config, CaptureConfig):
            return cls(config)
        return cls(CaptureConfig.from_dict(config))

    def add_route(self, route: FrameRoute) -> None:
        """Register one frame address binding. Duplicate addresses are rejected."""
        if not isinstance(route, FrameRoute):
            raise TypeError('add_route expects a FrameRoute')
        key = route.base_key
        if route.addressing == NORMAL_ADDRESSING:
            if key in self._normal_routes:
                raise ValueError('Duplicate configured frame address %r' % (key,))
            if key in self._extended_routes:
                raise ValueError('Frame address %r mixes normal and extended addressing' % (key,))
            self._normal_routes[key] = route
        else:
            ext_map = self._extended_routes.setdefault(key, {})
            if key in self._normal_routes:
                raise ValueError('Frame address %r mixes normal and extended addressing' % (key,))
            if route.address_byte in ext_map:
                raise ValueError(
                    'Duplicate configured extended address %r byte 0x%02X' % (key, route.address_byte))
            ext_map[route.address_byte] = route
        self._routes.append(route)
        self._build_peer_map(strict=False)

    def _build_peer_map(self, strict: bool = False) -> None:
        """Pair the two directions of every (channel, session).

        During incremental :meth:`add_route` calls ``strict=False`` tolerates
        routes whose peer has not been registered yet; the constructor runs a
        final strict pass once the full configuration is present.
        """
        self._peer = {}
        groups: Dict[Tuple[str, str], List[FrameRoute]] = {}
        for route in self._routes:
            groups.setdefault((route.channel, route.session), []).append(route)
        for (channel, session), routes in groups.items():
            by_dir: Dict[str, FrameRoute] = {}
            for r in routes:
                by_dir.setdefault(r.direction, r)
            # Explicit peer declarations win.
            for r in routes:
                if r.peer_direction is not None:
                    if r.peer_direction not in by_dir:
                        if strict:
                            raise ValueError(
                                'Route %s/%s/%s declares peer_direction=%r which is not configured'
                                % (channel, session, r.direction, r.peer_direction))
                        continue
                    self._peer[(channel, session, r.direction)] = (
                        channel, session, r.peer_direction)
            declared = {r.direction for r in routes if r.peer_direction is not None}
            # Auto-pair when exactly two directions exist and neither declared.
            dirs = list(by_dir.keys())
            if len(dirs) == 2 and not declared:
                d0, d1 = dirs
                self._peer[(channel, session, d0)] = (channel, session, d1)
                self._peer[(channel, session, d1)] = (channel, session, d0)
            elif len(dirs) > 2 and not declared and strict:
                # More than two directions without explicit pairing is ambiguous.
                raise ValueError(
                    'Session %r on channel %r has %d directions %s; set '
                    'peer_direction explicitly on each route'
                    % (session, channel, len(dirs), dirs))

    # -- feeding ------------------------------------------------------------

    def feed(self, frame: Any, channel: Optional[str] = None) -> List[Event]:
        """
        Feed one frame given as :class:`CaptureFrame`, a tuple, a mapping or a
        ``CanMessage``-like object.  Returns the events produced by this frame.
        """
        cf = CaptureFrame.coerce(frame, channel=channel)
        return self.feed_frame(cf.channel, cf.arbitration_id, cf.data,
                               is_extended_id=cf.is_extended_id, is_fd=cf.is_fd)

    def feed_frame(self,
                  channel: str,
                  arbitration_id: int,
                  data: Union[bytes, bytearray, memoryview, str],
                  is_extended_id: Union[bool, str, int, None] = False,
                  is_fd: bool = False,
                  *,
                  extended_id: Union[bool, str, int, None] = None,
                  id_type: Union[str, int, bool, None] = None,
                  fd: Optional[bool] = None,
                  input_index: Optional[int] = None) -> List[Event]:
        """
        Feed the next CAN data frame in capture order.

        The input sequence number is assigned automatically from 1 in call
        order; ``input_index`` may override it (mainly for replay/testing).
        The arbitration-ID width can be given positionally as
        ``is_extended_id`` (bool) or via the ``id_type``/``extended_id``
        keywords (``'standard'``/``'extended'``, ``11``/``29`` or bool).
        Returns the events (messages and/or issues) emitted for this frame.
        """
        if self._finished:
            raise RuntimeError('CaptureDecoder.finish() has been called; no more frames can be fed')
        ext = _normalize_id_type(is_extended_id if is_extended_id is not False else None,
                                extended_id, id_type)
        if isinstance(data, str):
            data = bytes.fromhex(data)
        else:
            data = bytes(data)
        if len(data) > MAX_CAN_DATA_LEN:
            raise ValueError('CAN data field longer than 64 bytes')
        is_fd = bool(is_fd if fd is None else fd)

        self.frames_fed += 1
        if input_index is None:
            index = self.frames_fed
        else:
            index = int(input_index)
            if index < 1:
                raise ValueError('input_index must be >= 1')

        events: List[Event] = []
        route, prefix, unresolved = self._resolve(channel, arbitration_id, ext, data)

        if unresolved == 'unmapped':
            # Traffic on addresses the caller did not configure: ignore.
            self.frames_ignored += 1
            return events

        if unresolved == 'missing_address_byte':
            self._emit(events, DecodeIssue(
                index=index,
                code='missing_address_byte',
                reason='Extended-addressing frame on configured arbitration ID '
                       '0x%X has no address extension byte' % arbitration_id,
                channel=channel,
                details={'arbitration_id': arbitration_id, 'is_extended_id': ext,
                         'is_fd': is_fd}))
            return events

        if unresolved == 'unknown_address_byte':
            addr = data[0]
            if self.report_unknown_session:
                self._emit(events, DecodeIssue(
                    index=index,
                    code='unknown_session',
                    reason='No configured session/direction for extended address '
                           'byte 0x%02X on channel %r arbitration ID 0x%X'
                           % (addr, channel, arbitration_id),
                    channel=channel,
                    details={'arbitration_id': arbitration_id, 'address_byte': addr,
                             'is_extended_id': ext, 'is_fd': is_fd}))
            else:
                self.frames_ignored += 1
            return events

        assert route is not None
        self._handle_routed(index, route, data, prefix, is_fd, events)
        return events

    def _resolve(self, channel: str, arb: int, ext: bool,
                 data: bytes) -> Tuple[Optional[FrameRoute], int, Optional[str]]:
        base = (channel, arb, ext)
        normal = self._normal_routes.get(base)
        if normal is not None:
            return normal, 0, None
        ext_map = self._extended_routes.get(base)
        if ext_map is not None:
            if len(data) < 1:
                return None, 1, 'missing_address_byte'
            route = ext_map.get(data[0])
            if route is not None:
                return route, 1, None
            return None, 1, 'unknown_address_byte'
        return None, 0, 'unmapped'

    # -- event emission -----------------------------------------------------

    def _emit(self, events: List[Event], event: Event) -> None:
        events.append(event)
        if isinstance(event, DecodedMessage):
            self.messages_delivered += 1
            self.payload_bytes_delivered += len(event.payload)
        else:
            self.issues_reported += 1
        handler = self.event_handler
        if handler is not None:
            try:
                handler(event)
            except Exception:
                # A faulty consumer callback must not break decoding.
                pass

    def _issue(self, index: int, code: str, reason: str,
                route: Optional[FrameRoute] = None, *,
                direction: Optional[str] = None,
                first_index: Optional[int] = None,
                details: Optional[Mapping[str, Any]] = None) -> DecodeIssue:
        if route is not None:
            channel = route.channel
            session = route.session
            route_direction = route.direction
        else:
            channel = session = route_direction = None
        return DecodeIssue(
            index=index, code=code, reason=reason,
            channel=channel, session=session,
            direction=direction if direction is not None else route_direction,
            first_index=first_index,
            details=dict(details or {}),
        )

    # -- per-frame dispatch -------------------------------------------------

    def _cap_for(self, route: FrameRoute) -> Optional[int]:
        return route.max_message_length if route.max_message_length is not None else self.max_message_length

    def _handle_routed(self, index: int, route: FrameRoute, data: bytes,
                       prefix: int, is_fd: bool, events: List[Event]) -> None:
        try:
            pdu = _parse_pdu(data, prefix)
        except _FrameParseError as exc:
            self._handle_parse_error(index, route, data, prefix, is_fd, exc, events)
            return

        if pdu.kind == PCI_SINGLE_FRAME:
            self._handle_sf(index, route, pdu, events)
        elif pdu.kind == PCI_FIRST_FRAME:
            self._handle_ff(index, route, pdu, events)
        elif pdu.kind == PCI_CONSECUTIVE_FRAME:
            self._handle_cf(index, route, pdu, events)
        elif pdu.kind == PCI_FLOW_CONTROL:
            self._handle_fc(index, route, pdu, events)
        else:  # pragma: no cover - parser rejects earlier
            self._emit(events, self._issue(
                index, 'unknown_frame_type', 'Unsupported ISO-TP frame type', route))

    def _handle_parse_error(self, index: int, route: FrameRoute, data: bytes,
                            prefix: int, is_fd: bool, exc: _FrameParseError,
                            events: List[Event]) -> None:
        kind = exc.pci_kind
        details = {'is_fd': bool(is_fd), 'data_len': len(data), 'prefix': prefix}
        # If the PCI nibble identifies a control frame, the bad frame only
        # terminates the reverse data transfer it controls.
        if kind == PCI_FLOW_CONTROL:
            peer = self._peer.get(route.state_key)
            target_key = (route.channel, route.session, peer[2]) if peer else None
            target = self._states.get(target_key) if target_key else None
            if target is not None:
                self._terminate(target, events, index, exc.code,
                               'Malformed Flow Control on %s: %s'
                               % (route.direction, exc.reason),
                               issue_route=route, issue_direction=target.route.direction,
                               issue_first=target.first_index, details=details)
            else:
                self._emit(events, self._issue(
                    index, exc.code, exc.reason, route, details=details))
            return

        # Known data-frame types (SF/FF/CF) on this direction's address kill
        # the unfinished transfer of the same direction, if any.
        if kind in (PCI_SINGLE_FRAME, PCI_FIRST_FRAME, PCI_CONSECUTIVE_FRAME):
            target = self._states.get(route.state_key)
            if target is not None:
                self._terminate(target, events, index, exc.code,
                               'Malformed data frame on %s: %s'
                               % (route.direction, exc.reason),
                               issue_route=route, issue_direction=route.direction,
                               issue_first=target.first_index, details=details)
                return

        # Unknown / unclassifiable frame type: report the frame itself only.
        self._emit(events, self._issue(
            index, exc.code, exc.reason, route, details=details))

    # -- Single Frame -------------------------------------------------------

    def _handle_sf(self, index: int, route: FrameRoute, pdu: _Pdu,
                   events: List[Event]) -> None:
        cap = self._cap_for(route)
        assert pdu.length is not None
        if cap is not None and pdu.length > cap:
            old = self._states.pop(route.state_key, None)
            if old is not None:
                old.discard()
            self._emit(events, self._issue(
                index, 'message_length_limit_exceeded',
                'Single Frame declared length %d exceeds configured limit %d'
                % (pdu.length, cap),
                route, first_index=old.first_index if old else None,
                details={'declared_length': pdu.length, 'limit': cap}))
            return

        # A new legal SF interrupts an unfinished multi-frame transfer in the
        # same direction; the SF itself is delivered normally.
        old = self._states.pop(route.state_key, None)
        if old is not None:
            old.discard()
            self._emit(events, self._issue(
                index, 'transfer_interrupted',
                'Unfinished multi-frame transfer starting at input #%d was '
                'interrupted by a new legal Single Frame at input #%d'
                % (old.first_index, index),
                route, first_index=old.first_index,
                details={'interrupted_first_index': old.first_index,
                         'interrupting_index': index,
                         'received': old.received, 'declared_length': old.length}))

        msg = DecodedMessage(
            channel=route.channel, session=route.session, direction=route.direction,
            first_index=index, last_index=index, payload=pdu.payload,
            cts_indices=(), length=pdu.length, frame_count=1)
        self._emit(events, msg)

    # -- First Frame --------------------------------------------------------

    def _handle_ff(self, index: int, route: FrameRoute, pdu: _Pdu,
                   events: List[Event]) -> None:
        assert pdu.length is not None
        length = pdu.length
        cap = self._cap_for(route)
        if cap is not None and length > cap:
            old = self._states.pop(route.state_key, None)
            if old is not None:
                old.discard()
            self._emit(events, self._issue(
                index, 'message_length_limit_exceeded',
                'First Frame declared length %d exceeds configured limit %d'
                % (length, cap),
                route, first_index=old.first_index if old else None,
                details={'declared_length': length, 'limit': cap,
                         'escape_sequence': pdu.escape}))
            return

        old = self._states.pop(route.state_key, None)
        if old is not None:
            old.discard()
            self._emit(events, self._issue(
                index, 'transfer_interrupted',
                'Unfinished multi-frame transfer starting at input #%d was '
                'interrupted by a new legal First Frame at input #%d'
                % (old.first_index, index),
                route, first_index=old.first_index,
                details={'interrupted_first_index': old.first_index,
                         'interrupting_index': index,
                         'received': old.received, 'declared_length': old.length}))

        transfer = _Transfer(route, index, length, self._temp_dir(), self.spill_threshold)
        ff_data = pdu.payload[:max(0, length)]
        transfer.sink.write(ff_data)
        transfer.received = len(ff_data)
        self._states[route.state_key] = transfer

        # Degenerate capture where the whole declared payload fits in the FF:
        # the transfer still waits for the required reverse permission, which
        # is handled when the CTS arrives.  Nothing to deliver yet.

    # -- Consecutive Frame --------------------------------------------------

    def _handle_cf(self, index: int, route: FrameRoute, pdu: _Pdu,
                   events: List[Event]) -> None:
        transfer = self._states.get(route.state_key)
        if transfer is None:
            self._emit(events, self._issue(
                index, 'unexpected_consecutive_frame',
                'Consecutive Frame SN=0x%X at input #%d has no active First Frame '
                'transfer on %s/%s/%s'
                % (pdu.sn, index, route.channel, route.session, route.direction),
                route, details={'sequence_number': pdu.sn}))
            return

        expected = transfer.expected_sn
        if pdu.sn != expected:
            self._terminate(
                transfer, events, index, 'invalid_consecutive_sequence',
                'Illegal Consecutive Frame sequence number at input #%d: '
                'received SN=0x%X, expected SN=0x%X (transfer first frame #%d)'
                % (index, pdu.sn, expected, transfer.first_index),
                issue_route=route, issue_direction=route.direction,
                issue_first=transfer.first_index,
                details={'received_sn': pdu.sn, 'expected_sn': expected,
                         'wrap_bits': 4})
            return

        # Permission gate.
        if transfer.state == _STATE_WAIT_FC or (
                transfer.state == _STATE_GRANT_FINITE
                and (transfer.quota_remaining or 0) <= 0):
            if transfer.cts_indices:
                reason = ('Consecutive Frame at input #%d arrived after the positive '
                          'block quota was exhausted; the grant(s) %s authorised only '
                          '%d CF frame(s)'
                          % (index, transfer.cts_indices, transfer.cf_count))
                code = 'consecutive_frame_after_quota_exhausted'
            else:
                reason = ('Consecutive Frame at input #%d arrived before any reverse '
                          'Flow Control permission was captured for transfer #%d'
                          % (index, transfer.first_index))
                code = 'consecutive_frame_without_flow_control'
            self._terminate(transfer, events, index, code, reason,
                            issue_route=route, issue_direction=route.direction,
                            issue_first=transfer.first_index,
                            details={'sequence_number': pdu.sn,
                                     'cts_indices': list(transfer.cts_indices),
                                     'cf_count': transfer.cf_count,
                                     'state': transfer.state})
            return

        # Authorised: consume one sequence slot and (for finite blocks) quota.
        if transfer.active_cts_index is not None:
            transfer.note_cts_used(transfer.active_cts_index)

        need = transfer.length - transfer.received
        chunk = pdu.payload[:max(0, need)]
        transfer.sink.write(chunk)
        transfer.received += len(chunk)
        transfer.last_index = index
        transfer.cf_count += 1
        transfer.expected_sn = (pdu.sn + 1) & 0x0F

        if transfer.state == _STATE_GRANT_FINITE:
            transfer.quota_remaining = (transfer.quota_remaining or 0) - 1

        if transfer.received >= transfer.length:
            # Last data frame arrived.  It may exactly consume the final quota
            # and the transfer still completes successfully.
            self._complete_transfer(transfer, events)
            return

        if transfer.state == _STATE_GRANT_FINITE and (transfer.quota_remaining or 0) <= 0:
            # Positive block quota exhausted: wait for the next permission.
            transfer.state = _STATE_WAIT_FC
            transfer.quota_remaining = 0
            transfer.active_cts_index = None

    # -- Flow Control -------------------------------------------------------

    def _handle_fc(self, index: int, route: FrameRoute, pdu: _Pdu,
                   events: List[Event]) -> None:
        peer = self._peer.get(route.state_key)
        if peer is None:
            self._emit(events, self._issue(
                index, 'flow_control_without_transfer',
                'Flow Control at input #%d on %s/%s/%s cannot be correlated to a '
                'reverse direction (session directions not paired)'
                % (index, route.channel, route.session, route.direction),
                route, details={'flow_status': pdu.flow_status,
                                'blocksize': pdu.blocksize}))
            return

        target_key = (route.channel, route.session, peer[2])
        transfer = self._states.get(target_key)
        if transfer is None:
            # A control frame with no corresponding transfer is reported and
            # must never authorise a First Frame that appears later.
            self._emit(events, self._issue(
                index, 'flow_control_without_transfer',
                'Flow Control at input #%d on direction %s has no active %s '
                'transfer in session %r'
                % (index, route.direction, peer[2], route.session),
                route, direction=peer[2],
                details={'flow_status': pdu.flow_status, 'blocksize': pdu.blocksize,
                         'controlled_direction': peer[2]}))
            return

        fs = pdu.flow_status
        if fs == FLOW_OVERFLOW:
            self._terminate(
                transfer, events, index, 'flow_overflow',
                'Reverse Flow Control at input #%d reports Overflow; transfer '
                'starting at #%d is terminated and no payload is delivered'
                % (index, transfer.first_index),
                issue_route=route, issue_direction=target_key[2],
                issue_first=transfer.first_index,
                details={'flow_status': fs, 'blocksize': pdu.blocksize})
            return

        # CTS or Wait while the current block still has quota is a timing error.
        if transfer.state != _STATE_WAIT_FC:
            if fs == FLOW_CTS:
                code = 'unexpected_continue_to_send'
                what = 'Continue-To-Send'
            else:
                code = 'unexpected_wait'
                what = 'Wait'
            self._terminate(
                transfer, events, index, code,
                '%s Flow Control at input #%d arrived while the current block '
                'still had quota %s for transfer #%d; timing error, transfer '
                'terminated'
                % (what, index,
                   'unlimited' if transfer.state == _STATE_GRANT_UNLIMITED
                   else transfer.quota_remaining,
                   transfer.first_index),
                issue_route=route, issue_direction=target_key[2],
                issue_first=transfer.first_index,
                details={'flow_status': fs, 'blocksize': pdu.blocksize,
                         'quota_remaining': transfer.quota_remaining,
                         'state': transfer.state})
            return

        if fs == FLOW_WAIT:
            # Wait keeps the transfer waiting; it grants nothing.
            transfer.state = _STATE_WAIT_FC
            transfer.wait_count += 1
            transfer.last_wait_index = index
            return

        # FLOW_CTS while waiting: install the grant.
        assert fs == FLOW_CTS
        bs = pdu.blocksize if pdu.blocksize is not None else 0
        transfer.active_cts_index = index
        if bs == 0:
            transfer.state = _STATE_GRANT_UNLIMITED
            transfer.quota_remaining = None
        else:
            transfer.state = _STATE_GRANT_FINITE
            transfer.quota_remaining = bs

        # Degenerate case: all payload bytes already arrived in the FF.  The
        # required permission has now been captured, so deliver.
        if transfer.received >= transfer.length:
            self._complete_transfer(transfer, events)

    # -- completion / termination ------------------------------------------

    def _complete_transfer(self, transfer: _Transfer, events: List[Event]) -> None:
        key = transfer.route.state_key
        payload = transfer.sink.read_all()
        transfer.sink.discard()
        self._states.pop(key, None)
        if len(payload) != transfer.length:
            # Defensive: assembly shortfall should be impossible because writes
            # are bounded by the declared length, but never deliver wrong data.
            self._emit(events, self._issue(
                transfer.last_index, 'assembly_shortfall',
                'Assembled %d bytes but First Frame declared %d for transfer #%d'
                % (len(payload), transfer.length, transfer.first_index),
                transfer.route, direction=transfer.route.direction,
                first_index=transfer.first_index))
            return
        msg = DecodedMessage(
            channel=transfer.route.channel,
            session=transfer.route.session,
            direction=transfer.route.direction,
            first_index=transfer.first_index,
            last_index=transfer.last_index,
            payload=payload,
            cts_indices=tuple(transfer.cts_indices),
            length=transfer.length,
            frame_count=1 + transfer.cf_count)
        self._emit(events, msg)

    def _terminate(self, transfer: _Transfer, events: List[Event], index: int,
                   code: str, reason: str, *,
                   issue_route: Optional[FrameRoute] = None,
                   issue_direction: Optional[str] = None,
                   issue_first: Optional[int] = None,
                   details: Optional[Mapping[str, Any]] = None) -> None:
        key = transfer.route.state_key
        self._states.pop(key, None)
        transfer.discard()
        route = issue_route if issue_route is not None else transfer.route
        merged = {'received': transfer.received, 'declared_length': transfer.length,
                  'cf_count': transfer.cf_count,
                  'cts_indices': list(transfer.cts_indices),
                  'transfer_first_index': transfer.first_index}
        if details:
            merged.update(details)
        self._emit(events, self._issue(
            index, code, reason, route,
            direction=issue_direction if issue_direction is not None else transfer.route.direction,
            first_index=issue_first if issue_first is not None else transfer.first_index,
            details=merged))

    # -- end of capture -----------------------------------------------------

    def finish(self) -> List[DecodeIssue]:
        """
        Declare the capture exhausted.  Reports one ``incomplete_at_end`` issue
        per still-active transfer, anchored at its First Frame input index.
        Idempotent.
        """
        events: List[DecodeIssue] = []
        for key, transfer in list(self._states.items()):
            if transfer.state == _STATE_WAIT_FC:
                if transfer.cts_indices:
                    phase = 'waiting for the next Flow Control after block quota exhaustion'
                else:
                    phase = 'waiting for the first reverse Flow Control'
            elif transfer.state == _STATE_GRANT_FINITE:
                phase = 'mid-block with %d quota remaining' % (transfer.quota_remaining or 0)
            else:
                phase = 'unlimited grant active'
            events.append(DecodeIssue(
                index=transfer.first_index,
                code='incomplete_at_end',
                reason='Capture ended before transfer #%d (%s/%s/%s) completed: '
                       'assembled %d/%d bytes; %s'
                       % (transfer.first_index, transfer.route.channel,
                          transfer.route.session, transfer.route.direction,
                          transfer.received, transfer.length, phase),
                channel=transfer.route.channel,
                session=transfer.route.session,
                direction=transfer.route.direction,
                first_index=transfer.first_index,
                details={'received': transfer.received,
                         'declared_length': transfer.length,
                         'cf_count': transfer.cf_count,
                         'cts_indices': list(transfer.cts_indices),
                         'phase': phase}))
            transfer.discard()
        self._states.clear()
        self._finished = True
        return events

    def close(self) -> None:
        """Release spool files and any decoder-owned temporary directory."""
        for transfer in list(self._states.values()):
            transfer.discard()
        self._states.clear()
        if self._tmp_dir_owned and self._tmp_dir and os.path.isdir(self._tmp_dir):
            try:
                import shutil
                shutil.rmtree(self._tmp_dir, ignore_errors=True)
            except OSError:
                pass
        self._tmp_dir = None

    def __enter__(self) -> 'CaptureDecoder':
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # -- introspection ------------------------------------------------------

    @property
    def pending_count(self) -> int:
        return len(self._states)

    def pending(self) -> List[Dict[str, Any]]:
        """Small diagnostic snapshot of unfinished transfers (no payloads)."""
        out = []
        for t in self._states.values():
            out.append({
                'channel': t.route.channel,
                'session': t.route.session,
                'direction': t.route.direction,
                'first_index': t.first_index,
                'received': t.received,
                'declared_length': t.length,
                'cf_count': t.cf_count,
                'cts_indices': list(t.cts_indices),
                'state': t.state,
            })
        return out


# Descriptive aliases.
PassiveCaptureDecoder = CaptureDecoder
IsoTpCaptureDecoder = CaptureDecoder
PassiveIsoTpDecoder = CaptureDecoder


# ---------------------------------------------------------------------------
# One-shot convenience
# ---------------------------------------------------------------------------

def decode_capture(frames: Iterable[Any],
                    routes: Union[Sequence[FrameRoute], CaptureConfig, Mapping[str, Any], None] = None,
                    *,
                    max_message_length: Optional[int] = None,
                    tmpdir: Optional[str] = None,
                    spill_threshold: int = DEFAULT_SPILL_THRESHOLD,
                    report_unknown_session: bool = True
                    ) -> DecodeReport:
    """
    Feed an iterable of frames through a fresh :class:`CaptureDecoder` and run
    :meth:`CaptureDecoder.finish`.  Returns all delivered messages and issues.

    For very large interleaved captures prefer driving
    :class:`CaptureDecoder.feed_frame` incrementally and releasing each result.
    """
    decoder = CaptureDecoder(
        routes, max_message_length=max_message_length, tmpdir=tmpdir,
        spill_threshold=spill_threshold,
        report_unknown_session=report_unknown_session)
    report = DecodeReport()
    try:
        for frame in frames:
            events = decoder.feed(frame)
            for ev in events:
                if isinstance(ev, DecodedMessage):
                    report.messages.append(ev)
                else:
                    report.issues.append(ev)
        report.issues.extend(decoder.finish())
        report.frames_fed = decoder.frames_fed
    finally:
        decoder.close()
    return report


# ---------------------------------------------------------------------------
# JSON-lines / binary wire helpers for the process entry point
# ---------------------------------------------------------------------------

def event_to_json(event: Event) -> str:
    if isinstance(event, DecodedMessage):
        return json.dumps(event.to_dict('base64'), separators=(',', ':'), ensure_ascii=False)
    return json.dumps(event.to_dict(), separators=(',', ':'), ensure_ascii=False)


def frames_from_jsonl(text_iter: Iterable[str]) -> Iterator[CaptureFrame]:
    """Yield :class:`CaptureFrame` objects from JSON-lines frame records."""
    for line in text_iter:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        yield CaptureFrame.coerce(json.loads(line))


_BINARY_HEADER = struct.Struct('<BBHI')  # flags, channel_len, data_len, arb_id
_BINARY_FLAG_EXTENDED_ID = 0x01
_BINARY_FLAG_FD = 0x02


def write_binary_frame(stream: Any, frame: CaptureFrame) -> None:
    """Encode one frame in the compact length-prefixed binary stream."""
    channel_b = frame.channel.encode('utf-8')
    if len(channel_b) > 255:
        raise ValueError('channel name longer than 255 bytes')
    flags = 0
    if frame.is_extended_id:
        flags |= _BINARY_FLAG_EXTENDED_ID
    if frame.is_fd:
        flags |= _BINARY_FLAG_FD
    stream.write(_BINARY_HEADER.pack(flags, len(channel_b), len(frame.data),
                                      frame.arbitration_id))
    stream.write(channel_b)
    stream.write(frame.data)


def _read_exact(stream: Any, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def iter_binary_frames(stream: Any) -> Iterator[CaptureFrame]:
    """Yield :class:`CaptureFrame` records from the binary frame stream."""
    while True:
        header = _read_exact(stream, _BINARY_HEADER.size)
        if not header:
            return
        if len(header) < _BINARY_HEADER.size:
            raise ValueError('Truncated binary frame header')
        flags, ch_len, data_len, arb_id = _BINARY_HEADER.unpack(header)
        channel_b = _read_exact(stream, ch_len)
        if len(channel_b) < ch_len:
            raise ValueError('Truncated binary frame channel')
        data = _read_exact(stream, data_len)
        if len(data) < data_len:
            raise ValueError('Truncated binary frame data')
        yield CaptureFrame(
            channel=channel_b.decode('utf-8'),
            arbitration_id=arb_id,
            data=data,
            is_extended_id=bool(flags & _BINARY_FLAG_EXTENDED_ID),
            is_fd=bool(flags & _BINARY_FLAG_FD))


# ---------------------------------------------------------------------------
# Command line entry point:  python -m isotp.capture --config routes.json
# ---------------------------------------------------------------------------

def _build_arg_parser() -> Any:
    import argparse
    p = argparse.ArgumentParser(
        prog='python -m isotp.capture',
        description='Passive ISO-TP binary capture decoder (no bus frames sent). '
                    'Reads frames from JSON-lines or a compact binary stream and '
                    'writes JSON-lines DecodedMessage/DecodeIssue events.')
    p.add_argument('-c', '--config', required=True,
                   help='JSON configuration with "routes" and optional limits/tmpdir')
    p.add_argument('-i', '--input', default=None,
                   help='Input file (default: stdin)')
    p.add_argument('-o', '--output', default=None,
                   help='Output file (default: stdout)')
    p.add_argument('--protocol', choices=('jsonl', 'binary'), default='jsonl',
                   help='Input frame protocol (default: jsonl)')
    p.add_argument('--tmpdir', default=None, help='Override config temp directory')
    p.add_argument('--max-message-length', type=int, default=None,
                   help='Override decoder-wide declared-length cap')
    p.add_argument('--quiet-end', action='store_true',
                   help='Do not emit the final "end" summary record')
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    with open(args.config, 'r', encoding='utf-8') as fh:
        config = CaptureConfig.from_dict(json.load(fh))
    if args.tmpdir is not None:
        config = dataclasses.replace(config, tmpdir=args.tmpdir)
    if args.max_message_length is not None:
        config = dataclasses.replace(config, max_message_length=args.max_message_length)

    decoder = CaptureDecoder(config)
    out_fh = open(args.output, 'w', encoding='utf-8', buffering=1) if args.output else sys.stdout
    in_fh = open(args.input, 'rb' if args.protocol == 'binary' else 'r',
                 encoding=None if args.protocol == 'binary' else 'utf-8') if args.input else sys.stdin

    def emit(event: Event) -> None:
        out_fh.write(event_to_json(event) + '\n')
        out_fh.flush()

    try:
        if args.protocol == 'binary':
            frames = iter_binary_frames(in_fh.buffer if hasattr(in_fh, 'buffer') else in_fh)
        else:
            frames = frames_from_jsonl(in_fh)
        for frame in frames:
            for event in decoder.feed(frame):
                emit(event)
        for issue in decoder.finish():
            emit(issue)
        if not args.quiet_end:
            out_fh.write(json.dumps({
                'event': 'end',
                'frames_fed': decoder.frames_fed,
                'frames_ignored': decoder.frames_ignored,
                'messages_delivered': decoder.messages_delivered,
                'issues_reported': decoder.issues_reported,
            }, separators=(',', ':')) + '\n')
            out_fh.flush()
    finally:
        decoder.close()
        if args.input and in_fh is not sys.stdin:
            in_fh.close()
        if args.output and out_fh is not sys.stdout:
            out_fh.close()
    return 0


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
