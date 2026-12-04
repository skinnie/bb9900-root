// Modify BB 9900 Application Permissions record 0x1 (unsigned code)
// to grant all permissions, matching the signed code entries.
// Run: python3 extprop_then_btool.py ./perm_write [--dry-run]

#include "src/barry.h"
#include "src/m_desktop.h"
#include "src/builder.h"
#include <iostream>
#include <iomanip>
#include <cstring>
#include <vector>
using namespace std;
using namespace Barry;

class CaptureParser : public Parser {
public:
    DBData captured;
    bool got;
    CaptureParser() : got(false) {}
    void ParseRecord(const DBData &data, const IConverter *ic) {
        captured = data;
        got = true;
    }
};

void hexdump(const unsigned char *d, size_t off, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (i % 16 == 0) cout << "  " << hex << setw(4) << setfill('0') << i << ": ";
        cout << hex << setw(2) << setfill('0') << (unsigned)d[off+i] << " ";
        if (i % 16 == 15 || i == len - 1) cout << endl;
    }
}

int main(int argc, char *argv[])
{
    bool dry_run = (argc > 1 && string(argv[1]) == "--dry-run");

    try {
        Init();
        Probe probe;
        if (probe.GetCount() == 0) { cerr << "No device" << endl; return 1; }
        Controller con(probe.Get(0));
        Mode::Desktop desktop(con);
        desktop.Open();
        cout << "Desktop open" << endl;

        unsigned int dbId = desktop.GetDBID("Application Permissions");
        RecordStateTable rst;
        desktop.GetRecordStateTable(dbId, rst);

        int idx = -1;
        for (auto &p : rst.StateMap) {
            cout << "  idx=" << p.first << " id=0x" << hex << p.second.RecordId << dec << endl;
            if (p.second.RecordId == 0x1) idx = p.first;
        }
        if (idx < 0) { cerr << "Record 0x1 not found" << endl; return 1; }

        // Read the record
        CaptureParser cap;
        desktop.GetRecord(dbId, idx, cap);
        if (!cap.got) { cerr << "No data" << endl; return 1; }

        const Data &raw = cap.captured.GetData();
        size_t off = cap.captured.GetOffset();
        size_t recLen = raw.GetSize() - off;
        const unsigned char *p = raw.GetData();

        cout << "Record 0x1 (offset=" << off << " recLen=" << recLen << "):" << endl;
        hexdump(p, off, recLen);

        // Modify field 3 and field 6 by pattern
        // Field 3: 04 00 03 XX XX XX XX -> 04 00 03 ff ff ff 3f
        // Field 6: 08 00 06 XX XX XX XX XX XX XX XX -> 08 00 06 00 00 c0 73 ff ff ff 3f
        Data &mutable_data = cap.captured.UseData();
        unsigned char *buf = mutable_data.GetBuffer();
        bool f3 = false, f6 = false;

        for (size_t i = off; i + 6 < raw.GetSize(); i++) {
            if (buf[i] == 0x04 && buf[i+1] == 0x00 && buf[i+2] == 0x03) {
                cout << "\nField 3 at +" << hex << (i-off) << ": "
                     << setw(2) << setfill('0') << (unsigned)buf[i+3] << " "
                     << setw(2) << setfill('0') << (unsigned)buf[i+4] << " "
                     << setw(2) << setfill('0') << (unsigned)buf[i+5] << " "
                     << setw(2) << setfill('0') << (unsigned)buf[i+6] << endl;
                buf[i+3] = 0xff; buf[i+4] = 0xff; buf[i+5] = 0xff; buf[i+6] = 0x3f;
                f3 = true;
                cout << "  -> ff ff ff 3f" << endl;
            }
        }
        for (size_t i = off; i + 10 < raw.GetSize(); i++) {
            if (buf[i] == 0x08 && buf[i+1] == 0x00 && buf[i+2] == 0x06) {
                cout << "\nField 6 at +" << hex << (i-off) << ": ";
                for (int j = 3; j < 11; j++)
                    cout << setw(2) << setfill('0') << (unsigned)buf[i+j] << " ";
                cout << endl;
                buf[i+3] = 0x00; buf[i+4] = 0x00;
                buf[i+5] = 0xc0; buf[i+6] = 0x73;
                buf[i+7] = 0xff; buf[i+8] = 0xff;
                buf[i+9] = 0xff; buf[i+10]= 0x3f;
                f6 = true;
                cout << "  -> 00 00 c0 73 ff ff ff 3f" << endl;
            }
        }
        mutable_data.ReleaseBuffer();

        if (!f3 || !f6) {
            cerr << "Fields not found (f3=" << f3 << " f6=" << f6 << ")" << endl;
            return 1;
        }

        cout << "\nModified record:" << endl;
        hexdump(cap.captured.GetData().GetData(), off, recLen);

        if (dry_run) {
            cout << "\n--- DRY RUN ---" << endl;
            return 0;
        }

        cout << "\nWriting..." << endl;
        DBDataBuilder builder(cap.captured);
        desktop.SetRecord(dbId, idx, builder);
        cout << "*** WRITTEN ***" << endl;

        // Verify
        CaptureParser verify;
        desktop.GetRecord(dbId, idx, verify);
        if (verify.got) {
            const Data &vd = verify.captured.GetData();
            size_t vo = verify.captured.GetOffset();
            cout << "\nVerification read:" << endl;
            hexdump(vd.GetData(), vo, vd.GetSize() - vo);
        }

    } catch (exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
