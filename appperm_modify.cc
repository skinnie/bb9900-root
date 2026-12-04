// Modify Application Permissions DB to grant full permissions to unsigned apps
// Record 1 (unsigned apps default) has field 3 = 00 00 00 00
// Set it to ff ff ff 3f (same as signed modules)
#include "src/barry.h"
#include "src/m_desktop.h"
#include "src/builder.h"
#include <iostream>
#include <iomanip>
#include <cstring>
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
    string action = argc > 1 ? argv[1] : "dump";

    try {
        Init();
        Probe probe;
        if (probe.GetCount() == 0) { cerr << "No device" << endl; return 1; }
        Controller con(probe.Get(0));
        Mode::Desktop desktop(con);
        desktop.Open();

        unsigned int dbId = desktop.GetDBID("Application Permissions");
        RecordStateTable rst;
        desktop.GetRecordStateTable(dbId, rst);
        cout << "Application Permissions records: " << rst.StateMap.size() << endl;

        // Dump all records
        for (auto &p : rst.StateMap) {
            cout << "\n  idx=" << p.first << " id=0x" << hex << p.second.RecordId << dec << endl;
            CaptureParser cap;
            desktop.GetRecord(dbId, p.first, cap);
            if (!cap.got) continue;
            const Data &raw = cap.captured.GetData();
            size_t off = cap.captured.GetOffset();
            hexdump(raw.GetData(), off, raw.GetSize() - off);
        }

        if (action == "modify") {
            // Modify Record 1 (idx=1, the unsigned apps default)
            // Change field 3 from 00000000 to ffffff3f
            // Also change field 6 from 0000000000000000 to 00c073ffffff3f
            cout << "\nModifying record idx=1 (unsigned apps default)..." << endl;
            CaptureParser cap;
            desktop.GetRecord(dbId, 1, cap);
            if (!cap.got) {
                cerr << "Could not read record 1" << endl;
                return 1;
            }

            Data &mut = cap.captured.UseData();
            unsigned char *buf = mut.GetBuffer();
            size_t off = cap.captured.GetOffset();
            size_t len = mut.GetSize() - off;

            // Find and patch field 3 (04 00 03 XX XX XX XX)
            bool patched3 = false;
            for (size_t j = off; j + 6 < mut.GetSize(); j++) {
                if (buf[j] == 0x04 && buf[j+1] == 0x00 && buf[j+2] == 0x03) {
                    cout << "  Field 3 at +" << hex << (j-off) << ": "
                         << setw(2) << (unsigned)buf[j+3] << " "
                         << setw(2) << (unsigned)buf[j+4] << " "
                         << setw(2) << (unsigned)buf[j+5] << " "
                         << setw(2) << (unsigned)buf[j+6] << endl;
                    buf[j+3] = 0xff; buf[j+4] = 0xff;
                    buf[j+5] = 0xff; buf[j+6] = 0x3f;
                    patched3 = true;
                    cout << "  -> ff ff ff 3f" << endl;
                    break;
                }
            }

            // Find and patch field 6 (08 00 06 XX XX XX XX XX XX XX XX)
            bool patched6 = false;
            for (size_t j = off; j + 10 < mut.GetSize(); j++) {
                if (buf[j] == 0x08 && buf[j+1] == 0x00 && buf[j+2] == 0x06) {
                    cout << "  Field 6 at +" << hex << (j-off) << ": ";
                    for (int k = 3; k < 11; k++)
                        cout << setw(2) << (unsigned)buf[j+k] << " ";
                    cout << endl;
                    // Set to same as signed modules: 00 00 c0 73 ff ff ff 3f
                    buf[j+3] = 0x00; buf[j+4] = 0x00;
                    buf[j+5] = 0xc0; buf[j+6] = 0x73;
                    buf[j+7] = 0xff; buf[j+8] = 0xff;
                    buf[j+9] = 0xff; buf[j+10] = 0x3f;
                    patched6 = true;
                    cout << "  -> 00 00 c0 73 ff ff ff 3f" << endl;
                    break;
                }
            }
            mut.ReleaseBuffer();

            if (!patched3 && !patched6) {
                cerr << "Could not find fields to patch" << endl;
                return 1;
            }

            cout << "Writing..." << endl;
            try {
                DBDataBuilder builder(cap.captured);
                desktop.SetRecord(dbId, 1, builder);
                cout << "*** WRITTEN ***" << endl;
            } catch (exception &e) {
                cerr << "Write FAILED: " << e.what() << endl;

                // Try AddRecord instead
                cout << "Trying AddRecord..." << endl;
                try {
                    DBDataBuilder builder2(cap.captured);
                    desktop.AddRecord(dbId, builder2);
                    cout << "*** ADDED ***" << endl;
                } catch (exception &e2) {
                    cerr << "AddRecord also FAILED: " << e2.what() << endl;
                }
            }
        }

    } catch (exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
