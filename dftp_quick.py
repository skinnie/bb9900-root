#!/usr/bin/env python3 -u
"""Focused DFTP read/write test for BB 9900.

Skips the 131-database Desktop walk that previously killed USB. It only:
  1. Barry init (same as bb9900_rootkit.py)
  2. SELECT_MODE Desktop, Bypass, RIM_DFTP and OPEN_SOCKET each
  3. GET /system/CreationInfo.txt
  4. PUT/GET/DELETE one small temp file on /SDCard/, /store/, /system/

Run with a freshly connected device:
    python3 -u dftp_quick.py

Log: dftp_quick.log
"""

import datetime
import os
import sys

import usb.core

import bb9900_rootkit as rk

HERE = os.path.dirname(os.path.abspath(__file__))
LOGFILE = os.path.join(HERE, 'dftp_quick.log')
rk.LOG = open(LOGFILE, 'w')

TEST_DATA = b'BB9900 DFTP quick test\n'


def banner(msg):
    rk.log('')
    rk.log('=' * 60)
    rk.log(msg)
    rk.log('=' * 60)


def brief(resp):
    if not resp:
        return '<empty>'
    txt = resp.decode('ascii', errors='replace')[:300]
    return txt.replace('\r', '\\r').replace('\n', '\\n')


def dftp_test(bb, root):
    path = root + '_root_test.tmp'

    cmd = 'PUT %s DFTP/1.3\r\ncontent-length: %d' % (path, len(TEST_DATA))
    put_resp = bb.dftp_cmd(cmd, TEST_DATA)
    rk.log('  PUT  %s -> %s' % (path, brief(put_resp)))
    if b'200' not in put_resp:
        return False

    get_resp = bb.dftp_cmd('GET %s DFTP/1.3' % path)
    rk.log('  GET  %s -> %s' % (path, brief(get_resp)))
    readback_ok = TEST_DATA in get_resp

    del_resp = bb.dftp_cmd('DELETE %s DFTP/1.3' % path)
    rk.log('  DEL  %s -> %s' % (path, brief(del_resp)))
    return readback_ok


def main():
    banner('BB 9900 focused DFTP test — %s' % datetime.datetime.now().isoformat())
    rk.log('Log: %s' % LOGFILE)

    bb = rk.BB9900()
    results = {}
    try:
        if not bb.connect():
            rk.log('Connect failed')
            return 1

        if not bb.open_modes():
            rk.log('Mode selection failed')
            return 1

        if bb.dftp_ch is None:
            rk.log('DFTP channel unavailable')
            return 1
        rk.log('DFTP channel: %d' % bb.dftp_ch)

        banner('Read check')
        info = bb.dftp_cmd('GET /system/CreationInfo.txt DFTP/1.3')
        rk.log('CreationInfo: %s' % brief(info))

        banner('Write / read-back / delete')
        for root in ('/SDCard/', '/store/', '/system/'):
            try:
                results[root] = dftp_test(bb, root)
            except usb.core.USBError as exc:
                rk.log('  %s failed with USB error: %s' % (root, exc))
                results[root] = False
                break

        banner('Summary')
        for root, ok in results.items():
            rk.log('DFTP %s: %s' % (root, 'READ/WRITE' if ok else 'READ or write failed'))
        if len(results) == 3 and all(results.values()):
            rk.log('RESULT: full DFTP read/write confirmed on all three filesystems')
        else:
            rk.log('RESULT: DFTP write not confirmed on every filesystem')
        return 0
    except usb.core.USBError as exc:
        rk.log('USB error: %s' % exc)
        return 1
    except Exception as exc:
        rk.log('%s: %s' % (type(exc).__name__, exc))
        return 1
    finally:
        bb.disconnect()
        rk.LOG.close()


if __name__ == '__main__':
    sys.exit(main())
