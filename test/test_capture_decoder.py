"""
Acceptance / unit tests for isotp.capture.CaptureDecoder.

Runs with the standard library only::

    python3 -m unittest test.test_capture_decoder -v

The heavy 32 x 3 MiB RSS scenario lives in a separate standalone harness
under /tmp/isotp-accept (it spawns feeder/decoder/consumer processes).
"""

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from isotp.capture import (  # noqa: E402
    CaptureDecoder, FrameRoute, CaptureFrame, DecodedMessage, DecodeIssue,
    decode_capture, event_to_json, write_binary_frame, iter_binary_frames,
    PartyAddress, party_routes,
    FLOW_CTS, FLOW_WAIT, FLOW_OVERFLOW,
)
import isotp.decoder as decoder_alias  # noqa: E402
import isotp.passive as passive_alias  # noqa: E402
import isotp  # noqa: E402

CHAN = 'can0'
ID_DATA = 0x701
ID_CTRL = 0x702


def route_data(channel=CHAN, arb=ID_DATA, session='diag', direction='tester->ecu',
               **kw):
    return FrameRoute(channel=channel, arbitration_id=arb, session=session,
                      direction=direction, **kw)


def route_ctrl(channel=CHAN, arb=ID_CTRL, session='diag', direction='ecu->tester',
               **kw):
    return FrameRoute(channel=channel, arbitration_id=arb, session=session,
                      direction=direction, **kw)


ROUTES_701_702 = [route_data(), route_ctrl()]


# -- frame builders ---------------------------------------------------------

def sf(payload, pad_to=None, pad_byte=0xCC, fd=False, escape=None):
    p = bytes(payload)
    if escape is None:
        escape = len(p) > 7 or fd and len(p) > 7
    if escape:
        head = bytes([0x00, len(p)]) + p
    else:
        head = bytes([len(p)]) + p
    if pad_to is not None and len(head) < pad_to:
        head += bytes([pad_byte]) * (pad_to - len(head))
    return head


def ff_classic(length, head):
    return bytes([0x10 | ((length >> 8) & 0x0F), length & 0xFF]) + bytes(head)


def ff_fd32(length, head):
    return bytes([0x10, 0x00]) + int(length).to_bytes(4, 'big') + bytes(head)


def cf(sn, data, pad_to=None, pad_byte=0xCC):
    out = bytes([0x20 | (sn & 0x0F)]) + bytes(data)
    if pad_to is not None and len(out) < pad_to:
        out += bytes([pad_byte]) * (pad_to - len(out))
    return out


def fc(status=FLOW_CTS, bs=0, stmin=0x00):
    return bytes([0x30 | (status & 0x0F), bs & 0xFF, stmin & 0xFF])


def ext(prefix_byte, pdu):
    return bytes([prefix_byte]) + bytes(pdu)


def feed_all(dec, frames):
    """frames: iterable of (channel, id, data, ext?, fd?). Returns events."""
    events = []
    for f in frames:
        ch, arb, data = f[0], f[1], f[2]
        ext_id = f[3] if len(f) > 3 else False
        fd = f[4] if len(f) > 4 else False
        events.extend(dec.feed_frame(ch, arb, data, is_extended_id=ext_id, is_fd=fd))
    return events


def run_capture(frames, routes=None, **kw):
    dec = CaptureDecoder(routes if routes is not None else ROUTES_701_702, **kw)
    events = feed_all(dec, frames)
    events.extend(dec.finish())
    dec.close()
    msgs = [e for e in events if isinstance(e, DecodedMessage)]
    issues = [e for e in events if isinstance(e, DecodeIssue)]
    return msgs, issues, dec


def seed20(payload=None, fc_frames=None, cf_order=('cf1', 'cf2'),
           include_cf_pad=True):
    """Build the prompt's 20-byte FF + SN1/SN2 capture.

    fc_frames: list of (index_position_placeholder, (arb, data, ext, fd))
    inserted between frames is handled by caller; here we return base frames
    with markers. Simpler: return ordered list where FC entries are given as
    tuples ('fc', data).
    """
    payload = payload if payload is not None else bytes(range(20))
    frames = [('data', ff_classic(20, payload[0:6]), False, False)]
    for item in fc_frames or []:
        frames.append(('fc', item, False, False))
    cf1 = cf(1, payload[6:13])
    cf2 = cf(2, payload[13:20], pad_to=8 if include_cf_pad else None)
    order = {'cf1': cf1, 'cf2': cf2}
    for name in cf_order:
        frames.append(('data', order[name], False, False))
    out = []
    for kind, data, ext, fd in frames:
        arb = ID_DATA if kind == 'data' else ID_CTRL
        out.append((CHAN, arb, data, ext, fd))
    return out, payload


class SeedScenarioTests(unittest.TestCase):

    def test_prompt_seed_cts0_delivers_20_bytes(self):
        frames, payload = seed20(fc_frames=[fc(0, 0, 0)])
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(issues, [])
        self.assertEqual(len(msgs), 1)
        m = msgs[0]
        self.assertEqual((m.channel, m.session, m.direction),
                         (CHAN, 'diag', 'tester->ecu'))
        self.assertEqual((m.first_index, m.last_index), (1, 4))
        self.assertEqual(m.cts_indices, (2,))
        self.assertEqual(m.length, 20)
        self.assertEqual(m.frame_count, 3)
        self.assertEqual(m.payload, payload)
        # aliases
        self.assertEqual(m.head_index, 1)
        self.assertEqual(m.tail_index, 4)
        self.assertEqual(m.first_frame_index, 1)
        self.assertEqual(m.last_frame_index, 4)
        self.assertEqual(m.granted_cts_indices, (2,))

    def test_no_flow_control_racing_cf_rejected(self):
        frames, payload = seed20(fc_frames=[])
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(msgs, [])
        codes = [i.code for i in issues]
        self.assertIn('consecutive_frame_without_flow_control', codes)
        racing = next(i for i in issues if i.code ==
                      'consecutive_frame_without_flow_control')
        self.assertEqual(racing.index, 2)  # first CF is input #2
        self.assertEqual(racing.first_index, 1)
        self.assertEqual(racing.direction, 'tester->ecu')

    def test_single_bs1_grant_then_second_cf_races(self):
        frames, _ = seed20(fc_frames=[fc(0, 1, 0)])
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(msgs, [])
        race = next(i for i in issues
                     if i.code == 'consecutive_frame_after_quota_exhausted')
        # order: FF#1 FC#2 CF1#3 CF2#4
        self.assertEqual(race.index, 4)
        self.assertEqual(race.first_index, 1)
        self.assertIn(2, race.details['cts_indices'])

    def test_single_bs2_grant_exactly_covers_two_cfs(self):
        frames, payload = seed20(fc_frames=[fc(0, 2, 0)])
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(issues, [])
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].payload, payload)
        self.assertEqual(msgs[0].cts_indices, (2,))
        self.assertEqual((msgs[0].first_index, msgs[0].last_index), (1, 4))

    def test_two_bs1_grants_each_authorise_one_cf(self):
        payload = bytes(range(20))
        frames = [
            (CHAN, ID_DATA, ff_classic(20, payload[0:6])),          # 1 FF
            (CHAN, ID_CTRL, fc(0, 1, 0)),                            # 2 FC1
            (CHAN, ID_DATA, cf(1, payload[6:13])),                   # 3 CF1
            (CHAN, ID_CTRL, fc(0, 1, 0)),                            # 4 FC2
            (CHAN, ID_DATA, cf(2, payload[13:20], pad_to=8)),        # 5 CF2
        ]
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(issues, [])
        self.assertEqual(len(msgs), 1)
        m = msgs[0]
        self.assertEqual(m.payload, payload)
        self.assertEqual(m.cts_indices, (2, 4))
        self.assertEqual((m.first_index, m.last_index), (1, 5))

    def test_end_incomplete_anchored_at_first_frame(self):
        payload = bytes(range(20))
        frames = [
            (CHAN, ID_DATA, ff_classic(20, payload[0:6])),   # 1
            (CHAN, ID_CTRL, fc(0, 1, 0)),                   # 2 BS1
            (CHAN, ID_DATA, cf(1, payload[6:13])),          # 3 consumes quota
            # capture ends; CF2 missing
        ]
        dec = CaptureDecoder(ROUTES_701_702)
        ev = feed_all(dec, frames)
        end_issues = dec.finish()
        dec.close()
        frame_issues = [e for e in ev if isinstance(e, DecodeIssue)]
        self.assertEqual(frame_issues, [])  # no frame-level error yet
        self.assertEqual(len(end_issues), 1)
        e = end_issues[0]
        self.assertEqual(e.code, 'incomplete_at_end')
        self.assertEqual(e.index, 1)  # located via FF
        self.assertEqual(e.first_index, 1)
        self.assertEqual(e.direction, 'tester->ecu')
        self.assertEqual(e.details['received'], 13)
        self.assertEqual(e.details['declared_length'], 20)


class SingleFrameTests(unittest.TestCase):

    def test_classic_sf_direct_delivery(self):
        dec = CaptureDecoder(ROUTES_701_702)
        evs = dec.feed_frame(CHAN, ID_DATA, sf(b'hello'), is_fd=False)
        evs += dec.finish()
        dec.close()
        msgs = [e for e in evs if isinstance(e, DecodedMessage)]
        issues = [e for e in evs if isinstance(e, DecodeIssue)]
        self.assertEqual(issues, [])
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].payload, b'hello')
        self.assertEqual((msgs[0].first_index, msgs[0].last_index), (1, 1))
        self.assertEqual(msgs[0].cts_indices, ())

    def test_classic_sf_with_padding_stripped(self):
        dec = CaptureDecoder(ROUTES_701_702)
        evs = dec.feed_frame(CHAN, ID_DATA, sf(b'AB', pad_to=8, pad_byte=0x00))
        evs += dec.finish()
        dec.close()
        m = [e for e in evs if isinstance(e, DecodedMessage)][0]
        self.assertEqual(m.payload, b'AB')

    def test_can_fd_sf_extended_length_50(self):
        payload = bytes((i * 7 + 1) % 256 for i in range(50))
        frame = sf(payload, pad_to=64, fd=True)
        self.assertEqual(len(frame), 64)
        dec = CaptureDecoder(ROUTES_701_702)
        evs = dec.feed_frame(CHAN, ID_DATA, frame, is_fd=True)
        evs += dec.finish()
        dec.close()
        m = [e for e in evs if isinstance(e, DecodedMessage)]
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0].payload, payload)
        self.assertEqual(m[0].length, 50)

    def test_can_fd_sf_extended_length_max_62(self):
        payload = bytes(range(62))
        frame = sf(payload, pad_to=64, fd=True)
        self.assertEqual(frame[:2], b'\x00\x3e')
        dec = CaptureDecoder(ROUTES_701_702)
        evs = dec.feed_frame(CHAN, ID_DATA, frame, is_fd=True)
        evs += dec.finish()
        dec.close()
        m = [e for e in evs if isinstance(e, DecodedMessage)]
        self.assertEqual(m[0].payload, payload)

    def test_length_cap_global(self):
        dec = CaptureDecoder(ROUTES_701_702, max_message_length=16)
        evs = dec.feed_frame(CHAN, ID_DATA, sf(bytes(20)))
        evs += dec.feed_frame(CHAN, ID_DATA, sf(b'ok'))  # legal after rejection
        evs += dec.finish()
        dec.close()
        issues = [e for e in evs if isinstance(e, DecodeIssue)]
        msgs = [e for e in evs if isinstance(e, DecodedMessage)]
        self.assertEqual([i.code for i in issues],
                         ['message_length_limit_exceeded'])
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].payload, b'ok')

    def test_length_cap_per_route(self):
        routes = [route_data(max_message_length=10), route_ctrl()]
        dec = CaptureDecoder(routes)
        evs = dec.feed_frame(CHAN, ID_DATA, sf(bytes(11)))
        evs += dec.finish()
        dec.close()
        self.assertEqual(evs[0].code, 'message_length_limit_exceeded')


class LongAndWrapTests(unittest.TestCase):

    def test_32bit_ff_with_sn_wrap(self):
        # CAN FD: 32-bit FF carries 58 bytes; each CF carries 63.
        n = 1200
        payload = bytes((i * 13 + 5) & 0xFF for i in range(n))
        frames = [(CHAN, ID_DATA, ff_fd32(n, payload[0:58]), False, True),
                  (CHAN, ID_CTRL, fc(0, 0, 0), False, True)]
        pos = 58
        sn = 1
        cf_index = 0
        while pos < n:
            chunk = payload[pos:pos + 63]
            frames.append((CHAN, ID_DATA, cf(sn, chunk, pad_to=64), False, True))
            pos += len(chunk)
            sn = (sn + 1) & 0x0F
            cf_index += 1
        self.assertGreater(cf_index, 15)  # forces 0xF -> 0 wrap
        msgs, issues, dec = run_capture(frames)
        self.assertEqual(issues, [])
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].payload, payload)
        self.assertEqual(msgs[0].cts_indices, (2,))
        self.assertEqual(msgs[0].frame_count, 1 + cf_index)
        dec.close()

    def test_illegal_sn_terminates_only_that_direction(self):
        payload_a = bytes(range(30))
        # Session A on 0x701/0x702 with a bad SN at CF1 (expects 1, sends 5).
        frames_a = [
            (CHAN, ID_DATA, ff_classic(30, payload_a[0:6])),
            (CHAN, ID_CTRL, fc(0, 0, 0)),
            (CHAN, ID_DATA, cf(5, payload_a[6:13])),  # wrong
            (CHAN, ID_DATA, cf(2, payload_a[6:13])),  # no active transfer now
        ]
        # Session B uses a different channel with same IDs.
        ch_b = 'can1'
        routes = ROUTES_701_702 + [
            route_data(channel=ch_b, session='diag2'),
            route_ctrl(channel=ch_b, session='diag2'),
        ]
        payload_b = b'B' * 20
        frames_b = [
            (ch_b, ID_DATA, ff_classic(20, payload_b[0:6])),
            (ch_b, ID_CTRL, fc(0, 0, 0)),
            (ch_b, ID_DATA, cf(1, payload_b[6:13])),
            (ch_b, ID_DATA, cf(2, payload_b[13:20], pad_to=8)),
        ]
        dec = CaptureDecoder(routes)
        events = feed_all(dec, frames_a + frames_b)
        events += dec.finish()
        dec.close()
        msgs = [e for e in events if isinstance(e, DecodedMessage)]
        issues = [e for e in events if isinstance(e, DecodeIssue)]
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].channel, ch_b)
        self.assertEqual(msgs[0].payload, payload_b)
        codes = [i.code for i in issues]
        self.assertIn('invalid_consecutive_sequence', codes)
        bad = next(i for i in issues if i.code == 'invalid_consecutive_sequence')
        self.assertEqual(bad.index, 3)
        self.assertEqual(bad.details['expected_sn'], 1)
        self.assertEqual(bad.details['received_sn'], 5)
        self.assertEqual(bad.direction, 'tester->ecu')
        # The trailing CF of killed A is reported as unexpected CF.
        self.assertIn('unexpected_consecutive_frame', codes)


class MalformedAndControlTests(unittest.TestCase):

    def test_truncated_ff_length_field_variants(self):
        for bad in (b'\x10', b'\x10\x00\x00\x00'):
            dec = CaptureDecoder(ROUTES_701_702)
            evs = dec.feed_frame(CHAN, ID_DATA, bad)
            evs += dec.feed_frame(CHAN, ID_DATA, sf(b'after'))  # continues
            evs += dec.finish()
            dec.close()
            issues = [e for e in evs if isinstance(e, DecodeIssue)]
            msgs = [e for e in evs if isinstance(e, DecodedMessage)]
            self.assertEqual(len(issues), 1, bad.hex())
            self.assertEqual(issues[0].code, 'truncated_first_frame_length')
            self.assertEqual(issues[0].index, 1)
            self.assertEqual(issues[0].session, 'diag')
            self.assertEqual(issues[0].direction, 'tester->ecu')
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0].payload, b'after')

    def test_truncated_fc_terminates_reverse_transfer(self):
        payload = bytes(range(20))
        dec = CaptureDecoder(ROUTES_701_702)
        evs = dec.feed_frame(CHAN, ID_DATA, ff_classic(20, payload[0:6]))  # 1
        evs.extend(dec.feed_frame(CHAN, ID_CTRL, b'\x30'))                  # 2 truncated
        # New valid transfer after the bad control frame.
        evs.extend(dec.feed_frame(CHAN, ID_DATA,
                                  ff_classic(20, payload[0:6])))           # 3 new FF
        evs.extend(dec.feed_frame(CHAN, ID_CTRL, fc(0, 0, 0)))              # 4
        evs.extend(dec.feed_frame(CHAN, ID_DATA, cf(1, payload[6:13])))     # 5
        evs.extend(dec.feed_frame(CHAN, ID_DATA, cf(2, payload[13:20], 8)))  # 6
        evs += dec.finish()
        dec.close()
        issues = [e for e in evs if isinstance(e, DecodeIssue)]
        msgs = [e for e in evs if isinstance(e, DecodedMessage)]
        self.assertEqual(issues[0].code, 'truncated_flow_control')
        self.assertEqual(issues[0].index, 2)
        self.assertEqual(issues[0].direction, 'tester->ecu')  # controlled reverse
        self.assertEqual(issues[0].first_index, 1)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].first_index, 3)
        self.assertEqual(msgs[0].payload, payload)

    def test_fc_without_transfer_reported_and_not_stored(self):
        dec = CaptureDecoder(ROUTES_701_702)
        evs = dec.feed_frame(CHAN, ID_CTRL, fc(0, 0, 0))   # 1 stray CTS
        evs.extend(dec.feed_frame(CHAN, ID_DATA,
                                  ff_classic(20, bytes(range(20))[:6])))  # 2 FF
        evs.extend(dec.feed_frame(CHAN, ID_DATA,
                                  cf(1, bytes(range(6, 13)))))            # 3 CF1
        evs += dec.finish()
        dec.close()
        issues = [e for e in evs if isinstance(e, DecodeIssue)]
        codes = [i.code for i in issues]
        self.assertIn('flow_control_without_transfer', codes)
        # The stray FC at #1 must not authorise the FF at #2.
        self.assertIn('consecutive_frame_without_flow_control', codes)

    def test_cts_while_quota_remaining_is_timing_error(self):
        payload = bytes(range(40))
        frames = [
            (CHAN, ID_DATA, ff_classic(40, payload[0:6])),   # 1
            (CHAN, ID_CTRL, fc(0, 4, 0)),                      # 2 BS4
            (CHAN, ID_DATA, cf(1, payload[6:13])),              # 3 quota 3
            (CHAN, ID_CTRL, fc(0, 4, 0)),                      # 4 early CTS
        ]
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(msgs, [])
        e = next(i for i in issues if i.code == 'unexpected_continue_to_send')
        self.assertEqual(e.index, 4)
        self.assertEqual(e.first_index, 1)

    def test_wait_while_quota_remaining_is_timing_error(self):
        payload = bytes(range(40))
        frames = [
            (CHAN, ID_DATA, ff_classic(40, payload[0:6])),
            (CHAN, ID_CTRL, fc(0, 4, 0)),
            (CHAN, ID_DATA, cf(1, payload[6:13])),
            (CHAN, ID_CTRL, fc(FLOW_WAIT, 0, 0)),
        ]
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(msgs, [])
        self.assertIn('unexpected_wait', [i.code for i in issues])

    def test_wait_then_cts_completes_and_wait_not_listed(self):
        payload = bytes(range(20))
        frames = [
            (CHAN, ID_DATA, ff_classic(20, payload[0:6])),
            (CHAN, ID_CTRL, fc(FLOW_WAIT, 0, 0)),   # 2 wait, no event
            (CHAN, ID_CTRL, fc(FLOW_WAIT, 0, 0)),   # 3 wait
            (CHAN, ID_CTRL, fc(FLOW_CTS, 0, 0)),   # 4 grant
            (CHAN, ID_DATA, cf(1, payload[6:13])),  # 5
            (CHAN, ID_DATA, cf(2, payload[13:20], 8)),  # 6
        ]
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(issues, [])
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].cts_indices, (4,))
        self.assertEqual(msgs[0].payload, payload)

    def test_overflow_terminates(self):
        payload = bytes(range(20))
        frames = [
            (CHAN, ID_DATA, ff_classic(20, payload[0:6])),
            (CHAN, ID_CTRL, fc(FLOW_OVERFLOW, 0, 0)),
        ]
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(msgs, [])
        self.assertEqual(issues[0].code, 'flow_overflow')
        self.assertEqual(issues[0].index, 2)

    def test_unknown_frame_type_is_frame_only(self):
        payload = bytes(range(20))
        dec = CaptureDecoder(ROUTES_701_702)
        evs = dec.feed_frame(CHAN, ID_DATA, ff_classic(20, payload[0:6]))  # 1
        evs.extend(dec.feed_frame(CHAN, ID_CTRL, fc(0, 0, 0)))            # 2
        evs.extend(dec.feed_frame(CHAN, ID_DATA, cf(1, payload[6:13])))    # 3
        evs.extend(dec.feed_frame(CHAN, ID_DATA, b'\xF0\x00'))            # 4 unknown
        evs.extend(dec.feed_frame(CHAN, ID_DATA, cf(2, payload[13:20], 8)))  # 5
        evs += dec.finish()
        dec.close()
        issues = [e for e in evs if isinstance(e, DecodeIssue)]
        msgs = [e for e in evs if isinstance(e, DecodedMessage)]
        self.assertEqual([i.code for i in issues], ['unknown_frame_type'])
        self.assertEqual(issues[0].index, 4)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].payload, payload)


class AddressingTests(unittest.TestCase):

    def test_extended_addressing_shared_id_two_directions(self):
        arb = 0x18DA00F1
        routes = [
            FrameRoute(CHAN, arb, 'diag', 'req', is_extended_id=True,
                       addressing='extended', address_byte=0x10),
            FrameRoute(CHAN, arb, 'diag', 'rsp', is_extended_id=True,
                       addressing='extended', address_byte=0x20),
        ]
        payload = bytes(range(20))
        frames = [
            (CHAN, arb, ext(0x10, ff_classic(20, payload[0:6])), True, False),   # 1
            (CHAN, arb, ext(0x20, fc(0, 0, 0)), True, False),                   # 2
            (CHAN, arb, ext(0x10, cf(1, payload[6:13])), True, False),          # 3
            (CHAN, arb, ext(0x10, cf(2, payload[13:20], 8)), True, False),      # 4
        ]
        msgs, issues, _ = run_capture(frames, routes)
        self.assertEqual(issues, [])
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].direction, 'req')
        self.assertEqual(msgs[0].payload, payload)
        self.assertEqual(msgs[0].cts_indices, (2,))

        # Reverse direction transfer on the same shared ID.
        payload2 = b'R' * 12
        frames2 = [
            (CHAN, arb, ext(0x20, ff_classic(12, payload2[0:6])), True, False),  # 5
            (CHAN, arb, ext(0x10, fc(0, 0, 0)), True, False),                    # 6
            (CHAN, arb, ext(0x20, cf(1, payload2[6:12], 8)), True, False),      # 7
        ]
        dec = CaptureDecoder(routes)
        evs = feed_all(dec, frames + frames2)
        evs += dec.finish()
        dec.close()
        msgs = [e for e in evs if isinstance(e, DecodedMessage)]
        issues = [e for e in evs if isinstance(e, DecodeIssue)]
        self.assertEqual(issues, [])
        self.assertEqual([m.direction for m in msgs], ['req', 'rsp'])
        self.assertEqual([m.payload for m in msgs], [payload, payload2])
        self.assertEqual(msgs[1].cts_indices, (6,))

    def test_two_channels_same_arb_id(self):
        routes = ROUTES_701_702 + [
            route_data(channel='can1'), route_ctrl(channel='can1')]
        p0 = b'0' * 20
        p1 = b'1' * 20
        frames = []
        for ch, p in ((CHAN, p0), ('can1', p1)):
            frames += [
                (ch, ID_DATA, ff_classic(20, p[0:6])),
                (ch, ID_CTRL, fc(0, 0, 0)),
                (ch, ID_DATA, cf(1, p[6:13])),
                (ch, ID_DATA, cf(2, p[13:20], 8)),
            ]
        msgs, issues, _ = run_capture(frames, routes)
        self.assertEqual(issues, [])
        by_ch = {m.channel: m.payload for m in msgs}
        self.assertEqual(by_ch, {CHAN: p0, 'can1': p1})

    def test_unknown_address_byte_reported_unmapped_id_ignored(self):
        arb = 0x18DA00F1
        routes = [
            FrameRoute(CHAN, arb, 's', 'a', is_extended_id=True,
                       addressing='extended', address_byte=0x10),
            FrameRoute(CHAN, arb, 's', 'b', is_extended_id=True,
                       addressing='extended', address_byte=0x20),
        ]
        dec = CaptureDecoder(routes)
        evs = dec.feed_frame(CHAN, arb, b'\x99\x00', is_extended_id=True)  # unknown AE
        evs.extend(dec.feed_frame(CHAN, 0x123, b'\x01\x02'))             # unconfigured ID
        evs += dec.finish()
        dec.close()
        issues = [e for e in evs if isinstance(e, DecodeIssue)]
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].code, 'unknown_session')
        self.assertEqual(issues[0].index, 1)
        self.assertEqual(dec.frames_ignored, 1)


class InterruptionAndIsolationTests(unittest.TestCase):

    def test_new_ff_interrupts_old_and_new_completes(self):
        old_p = bytes(range(20))
        new_p = b'N' * 10
        frames = [
            (CHAN, ID_DATA, ff_classic(20, old_p[0:6])),   # 1 old FF
            (CHAN, ID_CTRL, fc(0, 0, 0)),                  # 2
            (CHAN, ID_DATA, cf(1, old_p[6:13])),           # 3 old partial
            (CHAN, ID_DATA, ff_classic(10, new_p[0:6])),  # 4 new FF interrupts
            (CHAN, ID_CTRL, fc(0, 0, 0)),                  # 5
            (CHAN, ID_DATA, cf(1, new_p[6:10], 8)),        # 6
        ]
        msgs, issues, _ = run_capture(frames)
        interrupts = [i for i in issues if i.code == 'transfer_interrupted']
        self.assertEqual(len(interrupts), 1)
        self.assertEqual(interrupts[0].first_index, 1)
        self.assertEqual(interrupts[0].index, 4)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].payload, new_p)
        self.assertEqual(msgs[0].first_index, 4)

    def test_new_sf_interrupts_old(self):
        old_p = bytes(range(20))
        frames = [
            (CHAN, ID_DATA, ff_classic(20, old_p[0:6])),  # 1
            (CHAN, ID_CTRL, fc(0, 0, 0)),                  # 2
            (CHAN, ID_DATA, cf(1, old_p[6:13])),          # 3
            (CHAN, ID_DATA, sf(b'AB')),                    # 4 SF interrupts
        ]
        msgs, issues, _ = run_capture(frames)
        self.assertEqual([i.code for i in issues], ['transfer_interrupted'])
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].payload, b'AB')
        self.assertEqual(msgs[0].first_index, 4)

    def test_bidirectional_sessions_control_only_reverse(self):
        p1 = bytes(range(20))           # tester -> ecu on 0x701
        p2 = b'E' * 12                  # ecu -> tester on 0x702
        frames = [
            # T1: data on 701, FC on 702
            (CHAN, ID_DATA, ff_classic(20, p1[0:6])),       # 1
            (CHAN, ID_CTRL, fc(0, 0, 0)),                    # 2 FC for T1
            (CHAN, ID_DATA, cf(1, p1[6:13])),               # 3
            (CHAN, ID_DATA, cf(2, p1[13:20], 8)),            # 4
            # T2: data on 702, FC on 701
            (CHAN, ID_CTRL, ff_classic(12, p2[0:6])),        # 5 FF of T2 (route ecu->tester)
            (CHAN, ID_DATA, fc(0, 0, 0)),                    # 6 FC for T2 on 701
            (CHAN, ID_CTRL, cf(1, p2[6:12], 8)),             # 7
        ]
        msgs, issues, _ = run_capture(frames)
        self.assertEqual(issues, [])
        self.assertEqual([(m.direction, m.payload, m.cts_indices) for m in msgs],
                         [('tester->ecu', p1, (2,)),
                          ('ecu->tester', p2, (6,))])

    def test_unrelated_session_delivered_while_other_waiting(self):
        routes = ROUTES_701_702 + [
            route_data(channel='can2', session='other', direction='a->b', arb=0x100),
            route_ctrl(channel='can2', session='other', direction='b->a', arb=0x101),
        ]
        dec = CaptureDecoder(routes)
        events = []
        # Session diag: FF only, left waiting.
        events += dec.feed_frame(CHAN, ID_DATA, ff_classic(100, b'x' * 6))
        # Other session completes fully.
        p = b'Z' * 8
        events += dec.feed_frame('can2', 0x100, sf(p))
        # End: diag reports incomplete; other already delivered.
        events += dec.finish()
        dec.close()
        msgs = [e for e in events if isinstance(e, DecodedMessage)]
        issues = [e for e in events if isinstance(e, DecodeIssue)]
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].session, 'other')
        self.assertEqual(issues[0].code, 'incomplete_at_end')
        self.assertEqual(issues[0].session, 'diag')


class ApiAndCliTests(unittest.TestCase):

    def test_callback_and_one_shot(self):
        seen = []
        dec = CaptureDecoder(ROUTES_701_702, event_handler=seen.append)
        dec.feed_frame(CHAN, ID_DATA, sf(b'cb'))
        dec.finish()
        dec.close()
        self.assertTrue(any(isinstance(e, DecodedMessage) for e in seen))

        frames = [(CHAN, ID_DATA, sf(b'one-shot'))]
        report = decode_capture(frames, ROUTES_701_702)
        self.assertEqual(report.messages[0].payload, b'one-shot')
        self.assertEqual(report.frames_fed, 1)

    def test_frame_input_variants(self):
        dec2 = CaptureDecoder(ROUTES_701_702)
        out = []
        out += dec2.feed(CaptureFrame(CHAN, ID_DATA, b'\x02AB'))
        out += dec2.feed((CHAN, ID_DATA, b'\x02CD'))
        out += dec2.feed({'channel': CHAN, 'arbitration_id': ID_DATA, 'data': '0145'})
        out += dec2.feed({'channel': CHAN, 'arbitration_id': ID_DATA, 'data': [0x01, 0x46]})
        out += dec2.finish()
        dec2.close()
        payloads = [m.payload for m in out if isinstance(m, DecodedMessage)]
        self.assertEqual(payloads, [b'AB', b'CD', b'E', b'F'])

    def test_cli_jsonl_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_path = os.path.join(td, 'cfg.json')
            in_path = os.path.join(td, 'in.jsonl')
            out_path = os.path.join(td, 'out.jsonl')
            with open(cfg_path, 'w') as fh:
                json.dump({'routes': [r.to_dict() for r in ROUTES_701_702]}, fh)
            p = bytes(range(20))
            lines = [
                {'channel': CHAN, 'arbitration_id': ID_DATA,
                 'data': ff_classic(20, p[0:6]).hex(), 'is_fd': False},
                {'channel': CHAN, 'arbitration_id': ID_CTRL,
                 'data': fc(0, 0, 0).hex()},
                {'channel': CHAN, 'arbitration_id': ID_DATA,
                 'data': cf(1, p[6:13]).hex()},
                {'channel': CHAN, 'arbitration_id': ID_DATA,
                 'data': cf(2, p[13:20], 8).hex()},
            ]
            with open(in_path, 'w') as fh:
                for ln in lines:
                    fh.write(json.dumps(ln) + '\n')
            proc = subprocess.run(
                [sys.executable, '-m', 'isotp.capture', '-c', cfg_path,
                 '-i', in_path, '-o', out_path],
                cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(out_path) as _fh:
                records = [json.loads(l) for l in _fh]
            kinds = [r['event'] for r in records]
            self.assertIn('message', kinds)
            msg = next(r for r in records if r['event'] == 'message')
            self.assertEqual(base64.b64decode(msg['payload_b64']), p)
            self.assertEqual(msg['cts_indices'], [2])
            self.assertEqual(records[-1]['event'], 'end')

    def test_cli_binary_protocol(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_path = os.path.join(td, 'cfg.json')
            bin_path = os.path.join(td, 'in.bin')
            out_path = os.path.join(td, 'out.jsonl')
            with open(cfg_path, 'w') as fh:
                json.dump({'routes': [r.to_dict() for r in ROUTES_701_702]}, fh)
            p = b'BIN' * 7  # 21 bytes -> FF classic + 3 CF? FF 6, remain 15 -> 3 CFs (7+7+1)
            frames = [
                CaptureFrame(CHAN, ID_DATA, ff_classic(21, p[0:6])),
                CaptureFrame(CHAN, ID_CTRL, fc(0, 0, 0)),
                CaptureFrame(CHAN, ID_DATA, cf(1, p[6:13])),
                CaptureFrame(CHAN, ID_DATA, cf(2, p[13:20])),
                CaptureFrame(CHAN, ID_DATA, cf(3, p[20:21], pad_to=8)),
            ]
            with open(bin_path, 'wb') as fh:
                for fr in frames:
                    write_binary_frame(fh, fr)
            # codec self-check
            with open(bin_path, 'rb') as fh:
                decoded = list(iter_binary_frames(fh))
            self.assertEqual(len(decoded), len(frames))
            proc = subprocess.run(
                [sys.executable, '-m', 'isotp.capture', '-c', cfg_path,
                 '-i', bin_path, '-o', out_path, '--protocol', 'binary'],
                cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(out_path) as _fh:
                records = [json.loads(l) for l in _fh]
            msg = next(r for r in records if r['event'] == 'message')
            self.assertEqual(base64.b64decode(msg['payload_b64']), p)
            self.assertEqual(msg['first_index'], 1)
            self.assertEqual(msg['last_index'], 5)


class SpillTests(unittest.TestCase):

    def test_interleaved_large_transfers_spill_to_disk(self):
        with tempfile.TemporaryDirectory(prefix='isotp-test-') as td:
            n_sessions = 4
            payload_size = 200_000
            routes = []
            for s in range(n_sessions):
                ch = f'can{s}'
                routes.append(route_data(channel=ch, arb=0x701, session=f's{s}'))
                routes.append(route_ctrl(channel=ch, arb=0x702, session=f's{s}'))
            dec = CaptureDecoder(routes, tmpdir=td, spill_threshold=4096)
            payloads = [bytes((s * 31 + i) & 0xFF for i in range(payload_size))
                        for s in range(n_sessions)]
            # Build per-session frame lists (CAN FD, 63-byte CF chunks).
            per_session = []
            for s in range(n_sessions):
                p = payloads[s]
                fl = [(f'can{s}', 0x701, ff_fd32(payload_size, p[0:58]), False, True),
                      (f'can{s}', 0x702, fc(0, 0, 0), False, True)]
                pos = 58
                sn = 1
                while pos < payload_size:
                    chunk = p[pos:pos + 63]
                    fl.append((f'can{s}', 0x701, cf(sn, chunk, pad_to=64), False, True))
                    pos += len(chunk)
                    sn = (sn + 1) & 0x0F
                per_session.append(fl)
            delivered = {}
            # Round-robin interleave all frames except the final CF of each.
            max_len = max(len(fl) for fl in per_session)
            for pos in range(max_len):
                for s in range(n_sessions):
                    fl = per_session[s]
                    if pos >= len(fl):
                        continue
                    is_last_cf = (pos == len(fl) - 1)
                    if is_last_cf:
                        continue
                    evs = dec.feed_frame(fl[pos][0], fl[pos][1], fl[pos][2],
                                         is_extended_id=fl[pos][3], is_fd=fl[pos][4])
                    for e in evs:
                        if isinstance(e, DecodedMessage):
                            delivered[e.session] = e.payload
            # All partial assemblies must have spooled files.
            files = os.listdir(td)
            self.assertGreater(len(files), 0)
            self.assertEqual(dec.pending_count, n_sessions)
            # Now deliver the final frame of each session one by one.
            for s in range(n_sessions):
                fl = per_session[s]
                last = fl[-1]
                evs = dec.feed_frame(last[0], last[1], last[2],
                                     is_extended_id=last[3], is_fd=last[4])
                for e in evs:
                    if isinstance(e, DecodedMessage):
                        delivered[e.session] = e.payload
            end = dec.finish()
            dec.close()
            self.assertEqual(end, [])
            self.assertEqual(set(delivered), {f's{s}' for s in range(n_sessions)})
            for s in range(n_sessions):
                self.assertEqual(delivered[f's{s}'], payloads[s])


class ConfigAndAliasTests(unittest.TestCase):

    def test_party_routes_helper_and_lazy_top_level(self):
        routes = party_routes(
            'can0', 'diag',
            PartyAddress(0x701),
            {'arbitration_id': 0x702})
        self.assertEqual([(r.direction, r.peer_direction) for r in routes],
                         [('a_to_b', 'b_to_a'), ('b_to_a', 'a_to_b')])
        self.assertIs(isotp.CaptureDecoder, CaptureDecoder)
        self.assertIs(isotp.PartyAddress, PartyAddress)
        self.assertIs(isotp.party_routes, party_routes)
        self.assertIs(decoder_alias.CaptureDecoder, CaptureDecoder)
        self.assertIs(passive_alias.PassiveIsoTpDecoder, CaptureDecoder)

        payload = b'P' * 20
        frames = [
            ('can0', 0x701, ff_classic(20, payload[0:6])),
            ('can0', 0x702, fc(0, 0, 0)),
            ('can0', 0x701, cf(1, payload[6:13])),
            ('can0', 0x701, cf(2, payload[13:20], 8)),
        ]
        msgs, issues, _ = run_capture(frames, routes)
        self.assertEqual(issues, [])
        self.assertEqual(msgs[0].payload, payload)
        self.assertEqual(msgs[0].direction, 'a_to_b')
        self.assertEqual(msgs[0].cts_indices, (2,))

    def test_extended_party_pair_shares_id_with_address_bytes(self):
        routes = party_routes(
            'can0', 'ext-session',
            PartyAddress(0x18DA00F1, is_extended_id=True,
                         addressing='extended', address_byte=0x11),
            PartyAddress(0x18DA00F1, is_extended_id=True,
                         addressing='extended', address_byte=0x22),
            direction_a='req', direction_b='rsp')
        payload = b'X' * 20
        frames = [
            ('can0', 0x18DA00F1, ext(0x11, ff_classic(20, payload[0:6])), True),
            ('can0', 0x18DA00F1, ext(0x22, fc(0, 0, 0)), True),
            ('can0', 0x18DA00F1, ext(0x11, cf(1, payload[6:13])), True),
            ('can0', 0x18DA00F1, ext(0x11, cf(2, payload[13:20], 8)), True),
        ]
        msgs, issues, _ = run_capture(frames, routes)
        self.assertEqual(issues, [])
        self.assertEqual(msgs[0].direction, 'req')
        self.assertEqual(msgs[0].payload, payload)

    def test_duplicate_route_rejected(self):
        with self.assertRaises(ValueError):
            CaptureDecoder([route_data(), route_data()])
        with self.assertRaises(ValueError):
            CaptureDecoder([
                FrameRoute(CHAN, 0x100, 's', 'a', addressing='extended', address_byte=1),
                FrameRoute(CHAN, 0x100, 's', 'b', addressing='extended', address_byte=1),
            ])

    def test_bad_data_frame_terminates_active_direction_transfer(self):
        payload = bytes(range(20))
        dec = CaptureDecoder(ROUTES_701_702)
        evs = dec.feed_frame(CHAN, ID_DATA, ff_classic(20, payload[0:6]))  # 1
        evs.extend(dec.feed_frame(CHAN, ID_CTRL, fc(0, 0, 0)))            # 2
        evs.extend(dec.feed_frame(CHAN, ID_DATA, cf(1, payload[6:13])))   # 3 active
        evs.extend(dec.feed_frame(CHAN, ID_DATA, b'\x10'))                 # 4 truncated FF
        evs.extend(dec.feed_frame(CHAN, ID_DATA, sf(b'new')))             # 5 new SF
        evs += dec.finish()
        dec.close()
        issues = [e for e in evs if isinstance(e, DecodeIssue)]
        msgs = [e for e in evs if isinstance(e, DecodedMessage)]
        codes = [i.code for i in issues]
        self.assertIn('truncated_first_frame_length', codes)
        bad = next(i for i in issues if i.code == 'truncated_first_frame_length')
        self.assertEqual(bad.index, 4)
        self.assertEqual(bad.first_index, 1)  # killed the active transfer
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].payload, b'new')
        self.assertEqual(msgs[0].first_index, 5)

    def test_cli_wrapper_script(self):
        wrapper = '/workspace/scripts/isotp-capture'
        proc = subprocess.run([wrapper, '--help'], capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('passive iso-tp', proc.stdout.lower())

    def test_direct_script_path_entry(self):
        proc = subprocess.run(
            [sys.executable, '/workspace/isotp/capture.py', '--help'],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('--config', proc.stdout)


if __name__ == '__main__':
    unittest.main(verbosity=2)
