#!/usr/bin/env python3
"""Short, focused BbDevMgr transport probe for the BB 9900.

Unlike bb9900_rootkit.py this does NOT walk 131 databases or touch DFTP, so
it avoids the USB disconnect we saw during the long database pass. It:

  1. Barry init (ECHO + attributes + ExtProp) — same as the working toolkit
  2. SELECT_MODE "RIM Desktop" first, then "RIM Bypass", then OPEN_SOCKET
  3. Tries four wire formats for INFO_REQUEST / CHANNEL_OPEN / JAVADIAG
  4. Logs every raw reply to bbdevmgr_probe.log

Run with a freshly connected device (no prior bjavaloader session):
    python3 -u bbdevmgr_probe.py

Do NOT use -I: pycryptodome is installed in the user site-packages.
"""

import datetime
import os
import struct
import sys
import time

from bbdevmgr_auth import (
    BarryConnection,
    ChannelPacket,
    process_auth_challenge,
    build_javadiag_request,
)

HERE = os.path.dirname(os.path.abspath(__file__))
LOGFILE = os.path.join(HERE, 'bbdevmgr_probe.log')

_LOG = open(LOGFILE, 'w')


def emit(msg):
    line = '[%s] %s' % (datetime.datetime.now().strftime('%H:%M:%S'), msg)
    print(line, flush=True)
    _LOG.write(line + '\n')
    _LOG.flush()


def parse_reply(data):
    """Parse a reply from either socket 0 or a Barry data socket."""
    if not data or len(data) < 8:
        return None
    sock, size = struct.unpack_from('<HH', data)
    if sock == 0 and data[4] not in (0x13,):
        return ChannelPacket.from_bytes(data)
    # Data socket: [sock u16][size u16][cmd][ch][flags][seq][payload...]
    payload = data[8:max(8, 4 + size)]
    return ChannelPacket(data[4], data[5], data[6], data[7], payload)


def collect(conn, label, count=5, timeout=1800):
    """Read up to `count` replies, auto-acking 0x13 sequences."""
    found = []
    for _ in range(count):
        data = conn.bulk_read(65536, timeout)
        if data is None:
            break
        emit('  %s RAW %s' % (label, data.hex()[:100]))
        if len(data) >= 8 and data[4] == 0x13:
            conn.bulk_write(conn.build_cp(0x13, data[5],
                                          pl=data[8:12] if len(data) >= 12 else b'\x00' * 4))
            continue
        pkt = parse_reply(data)
        if pkt:
            emit('  %s PKT %r payload=%s' % (label, pkt, pkt.payload.hex()[:80]))
            found.append(pkt)
    return found


def try_transport(conn, bypass_ch, info, open_req, jdiag):
    """Return (name, sender, target_channel, commands) candidates.

    sender(ch, payload) sends one command using a specific wire format.
    """
    def ctrl(ch, payload):
        # Socket-0 control packet: the 8-byte header is the Barry header.
        conn.bulk_write(payload)

    def socket_framed(ch, payload):
        # ChannelPacket carried inside a Barry frame on the Bypass socket.
        conn.send_barry(ch, payload)

    def bare(ch, payload):
        # v31-style raw sub-commands on the Bypass socket.
        conn.send_barry(ch, payload)

    return [
        ('ctrl-socket0', ctrl, 0,
         {'info': info, 'open': open_req, 'jdiag': jdiag}),
        ('bypass-channelpkt', socket_framed, bypass_ch,
         {'info': info, 'open': open_req, 'jdiag': jdiag}),
        ('bypass-bare', bare, bypass_ch,
         {'info': b'\x40\x00\x00\x01\x00\x00',
          'open': b'\x03\xff',
          'jdiag': b'\x93\x00\x00\x00'}),
    ]


def complete_auth(conn, name, sender, ch, challenge):
    """Attempt RC4 auth and JAVADIAG_DUMP after a challenge is seen."""
    try:
        nonce, send_cipher, recv_cipher, response = process_auth_challenge(challenge.payload)
    except (ValueError, struct.error) as exc:
        emit('  AUTH parse failed: %s' % exc)
        return
    emit('  nonce=%s' % nonce.hex())
    resp_pkt = ChannelPacket(11 if challenge.cmd == 10 else 28,
                             challenge.channel_id, 0, conn.next_seq(), response)
    sender(ch, resp_pkt.to_bytes() if name != 'bypass-bare' else response)
    replies = collect(conn, 'AUTH-RESP', count=4, timeout=2000)
    for pkt in replies:
        if pkt.cmd == 12:
            emit('  *** AUTH SUCCESS ***')
            jd = build_javadiag_request(send_cipher)
            jd_pkt = ChannelPacket(20, challenge.channel_id, 0, conn.next_seq(), jd)
            sender(ch, jd_pkt.to_bytes() if name != 'bypass-bare' else jd)
            collect(conn, 'JAVADIAG', count=8, timeout=2000)
            return
        if pkt.cmd == 13:
            emit('  AUTH FAILURE')
            return


def main():
    emit('=== BB 9900 BbDevMgr focused probe ===')
    emit('Device must be freshly connected (no previous bjavaloader session).')
    args = sys.argv[1:]
    step = args[0] if args and not args[0].startswith('--') else 'full'
    no_open = '--no-open' in args
    reset_session = '--reset-session' in args
    mux_hex = None
    if '--mux-hex' in args:
        try:
            mux_hex = bytes.fromhex(args[args.index('--mux-hex') + 1])
        except (IndexError, ValueError):
            emit('--mux-hex needs a hex byte string')
            return 2
    close_ch = 9
    if '--close-ch' in args:
        try:
            close_ch = int(args[args.index('--close-ch') + 1])
        except (IndexError, ValueError):
            emit('--close-ch needs a channel number')
            return 2
    reuse_bypass = None
    if '--reuse-bypass' in args:
        try:
            reuse_bypass = int(args[args.index('--reuse-bypass') + 1])
        except (IndexError, ValueError):
            emit('--reuse-bypass needs a channel number')
            return 2
    skip_info = '--skip-info' in args or step in ('bypass-open', 'raw-mux', 'mux-open', 'mux-open2', 'mux-cmd', 'mux-ack')
    emit('step=%s open_socket=%s reset_session=%s reuse_bypass=%s skip_info=%s'
         % (step, not no_open, reset_session, reuse_bypass, skip_info))

    try:
        conn = BarryConnection()
        conn.claim()
        emit('Device found at 0fca:8004')
        if not conn.barry_init():
            emit('Barry init failed')
            return 1
        if reset_session:
            # SB_COMMAND_RESET clears stale Barry mode state without a full
            # reboot (the trick used by bb_flash_linux.py).
            emit('Sending SB_COMMAND_RESET to clear mode state')
            conn.bulk_write(conn.build_cp(3, 0xFF))
            for _ in range(5):
                r = conn.bulk_read(2000)
                if r is None:
                    break
                emit('  RESET reply: %s' % r.hex())
                if len(r) >= 8 and r[4] == 4:
                    break
            time.sleep(2)
            if not conn.barry_init():
                emit('Barry init after reset failed')
                return 1
        if reuse_bypass is not None:
            # Mode selection is one-shot per boot, but the socket can still be
            # opened in a later process. Reuse the ch from the previous run.
            bypass_ch = reuse_bypass
            emit('Reusing already-selected Bypass ch=%d (no SELECT_MODE)' % bypass_ch)
            if '--close-first' in args:
                emit('CLOSE_SOCKET ch=%d' % bypass_ch)
                conn.bulk_write(conn.build_cp(0x0B, bypass_ch))
                for _ in range(4):
                    r = conn.bulk_read(2000)
                    if r is None:
                        break
                    emit('  CLOSE reply: %s' % r.hex())
                    if len(r) >= 8 and r[4] == 0x13:
                        conn.bulk_write(conn.build_cp(0x13, r[5],
                                                      pl=r[8:12] if len(r) >= 12 else b'\x00' * 4))
                    elif len(r) >= 5 and r[4] in (0x0B, 0x0C):
                        break
            if not no_open:
                opened = conn.open_channel(bypass_ch)
                emit('OPEN_SOCKET ch=%d: %s' % (bypass_ch, 'OK' if opened else 'no reply'))
        else:
            if '--close-first' in args:
                emit('CLOSE_SOCKET ch=%d before mode select' % close_ch)
                conn.bulk_write(conn.build_cp(0x0B, close_ch))
                for _ in range(4):
                    r = conn.bulk_read(2000)
                    if r is None:
                        break
                    emit('  CLOSE reply: %s' % r.hex())
                    if len(r) >= 8 and r[4] == 0x13:
                        conn.bulk_write(conn.build_cp(0x13, r[5],
                                                      pl=r[8:12] if len(r) >= 12 else b'\x00' * 4))
                    elif len(r) >= 5 and r[4] in (0x0B, 0x0C):
                        break
            if conn.select_mode('RIM Desktop') is None:
                emit('RIM Desktop rejected')
                return 1
            bypass_ch = conn.select_mode('RIM Bypass')
            if bypass_ch is None:
                emit('RIM Bypass rejected')
                return 1
            if not no_open:
                opened = conn.open_channel(bypass_ch)
                emit('OPEN_SOCKET ch=%d: %s' % (bypass_ch, 'OK' if opened else 'no reply'))
            emit('Desktop + Bypass selected, bypass ch=%d' % bypass_ch)
    except Exception as exc:
        emit('Setup failed: %s: %s' % (type(exc).__name__, exc))
        return 1

    try:
        info = ChannelPacket(1, 0xFF, 0, conn.next_seq()).to_bytes()
        open_req = ChannelPacket(3, 0xFF, 0, conn.next_seq()).to_bytes()
        # Not sent during the transport probe: raw JAVADIAG (0x93) before auth
        # made the device reboot during the first run.
        jdiag = ChannelPacket(20, 0xFF, 0, conn.next_seq(),
                              struct.pack('<BBI', 0x93, 0, 0)).to_bytes()
        no_ui = ChannelPacket(17, 0xFF, 0, conn.next_seq()).to_bytes()

        transports = try_transport(conn, bypass_ch, info, open_req, jdiag)
        if step == 'combo':
            transports = [t for t in transports if t[0] in ('ctrl-socket0', 'bypass-channelpkt')]
        elif step in ('bypass-open', 'raw-mux', 'mux-open', 'mux-open2', 'mux-cmd', 'mux-ack'):
            transports = [t for t in transports if t[0] == 'bypass-channelpkt']
        elif step != 'full':
            transports = [t for t in transports if t[0] == 'ctrl-socket0']
        for name, sender, ch, cmds in transports:
            emit('--- transport: %s (ch=%d) ---' % (name, ch))
            try:
                replies = []
                if not skip_info:
                    sender(ch, cmds['info'])
                    replies = collect(conn, 'INFO', count=4, timeout=1800)
                if step in ('raw-mux', 'mux-open', 'mux-open2', 'mux-cmd', 'mux-ack'):
                    # v31 pcap pattern: DM sends this on the Bypass socket and
                    # receives a muxer/GME-Data notification.
                    sender(ch, b'\x40\x00\x00\x01\x00\x00')
                    collect(conn, 'MUX-INFO', count=6, timeout=3000)
                    if step == 'raw-mux':
                        break
                    if step == 'mux-ack':
                        emit('Sending ACK #1: 41 00 00')
                        sender(ch, b'\x41\x00\x00')
                        collect(conn, 'MUX-ACK1', count=8, timeout=3000)
                        emit('Sending ACK #2: 41 00 00')
                        sender(ch, b'\x41\x00\x00')
                        collect(conn, 'MUX-ACK2', count=8, timeout=3000)
                        break
                    if step == 'mux-open':
                        candidate = b'\x40\x01\x01'
                    elif step == 'mux-open2':
                        candidate = b'\x40\x00\x01\x01\x00\x00'
                    else:
                        candidate = mux_hex if mux_hex is not None else b''
                    emit('Sending mux candidate: %s' % candidate.hex())
                    sender(ch, candidate)
                    mux_replies = collect(conn, 'MUX-CMD', count=8, timeout=3000)
                    challenge = next((p for p in mux_replies if p.cmd in (10, 21)), None)
                    if challenge:
                        emit('AUTH CHALLENGE after mux command')
                        complete_auth(conn, name, sender, ch, challenge)
                    break
                if step == 'info':
                    emit('Stopping after INFO (step=info)')
                    continue
                if step == 'combo' and name == 'ctrl-socket0':
                    emit('Socket-0 INFO done — not sending CHANNEL_OPEN there')
                    continue
                if step == 'no-ui':
                    emit('Sending AUTH_RESPONSE_NO_UI without CHANNEL_OPEN')
                    sender(ch, no_ui)
                    collect(conn, 'NO-UI', count=5, timeout=3000)
                    continue
                sender(ch, cmds['open'])
                replies += collect(conn, 'OPEN', count=6, timeout=3000)
                if step == 'bypass-open':
                    emit('Stopping after Bypass-socket CHANNEL_OPEN')
                    break
                if step == 'open':
                    emit('Stopping after OPEN (step=open)')
                    continue
                if step == 'combo':
                    challenge = next((p for p in replies if p.cmd in (10, 21)), None)
                    if challenge:
                        emit('AUTH CHALLENGE on bypass socket — completing auth')
                        complete_auth(conn, name, sender, ch, challenge)
                    else:
                        emit('No challenge on bypass socket after OPEN')
                    break

                challenge = next((p for p in replies if p.cmd in (10, 21)), None)
                if challenge:
                    emit('AUTH CHALLENGE received — completing auth')
                    complete_auth(conn, name, sender, ch, challenge)
                else:
                    emit('No challenge after OPEN_ACK — trying AUTH_RESPONSE_NO_UI')
                    sender(ch, no_ui)
                    replies += collect(conn, 'NO-UI', count=5, timeout=3000)
                    challenge = next((p for p in replies if p.cmd in (10, 21)), None)
                    if challenge:
                        emit('AUTH CHALLENGE received via NO_UI — completing auth')
                        complete_auth(conn, name, sender, ch, challenge)
            except Exception as exc:
                emit('  %s failed: %s: %s' % (name, type(exc).__name__, exc))
                break

        emit('Done. Log: %s' % LOGFILE)
    finally:
        conn.release()
        _LOG.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
