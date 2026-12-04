// Modify IT Policy to try to bypass signing restrictions
// Two strategies:
// 1. Set AllowUnsigned to max value
// 2. Add new policy entries for unrestricted API access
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

        unsigned int dbId = desktop.GetDBID("Policy");
        RecordStateTable rst;
        desktop.GetRecordStateTable(dbId, rst);
        cout << "Policy records: " << rst.StateMap.size() << endl;

        // Dump all records with their indices
        for (auto &p : rst.StateMap) {
            cout << "\n  idx=" << p.first << " id=0x" << hex << p.second.RecordId << dec << endl;
            CaptureParser cap;
            desktop.GetRecord(dbId, p.first, cap);
            if (!cap.got) continue;
            const Data &raw = cap.captured.GetData();
            size_t off = cap.captured.GetOffset();
            hexdump(raw.GetData(), off, raw.GetSize() - off);
        }

        if (action == "modify-allowthirdparty") {
            // Record 5 (AllowThirdPartyApps) has field 3 = 00 00 00 00
            // Field 3 in that record appears to be a permissions bitmask
            // Let's set it to ff ff ff 3f (all permissions)
            int target = -1;
            for (auto &p : rst.StateMap) {
                CaptureParser cap;
                desktop.GetRecord(dbId, p.first, cap);
                if (!cap.got) continue;
                const Data &raw = cap.captured.GetData();
                size_t off = cap.captured.GetOffset();
                size_t len = raw.GetSize() - off;
                const unsigned char *d = raw.GetData() + off;
                // Look for "AllowThirdPartyApps" string
                for (size_t i = 0; i + 19 < len; i++) {
                    if (memcmp(d + i, "AllowThirdPartyApps", 19) == 0) {
                        target = p.first;
                        cout << "\nFound AllowThirdPartyApps at idx=" << target << endl;

                        // Modify field 3 (permissions) from 00000000 to ffffff3f
                        Data &mut = cap.captured.UseData();
                        unsigned char *buf = mut.GetBuffer();
                        for (size_t j = off; j + 6 < mut.GetSize(); j++) {
                            if (buf[j] == 0x04 && buf[j+1] == 0x00 && buf[j+2] == 0x03) {
                                cout << "Field 3 at +" << hex << (j-off) << ": "
                                     << (unsigned)buf[j+3] << " " << (unsigned)buf[j+4]
                                     << " " << (unsigned)buf[j+5] << " " << (unsigned)buf[j+6] << endl;
                                buf[j+3] = 0xff; buf[j+4] = 0xff;
                                buf[j+5] = 0xff; buf[j+6] = 0x3f;
                                cout << "-> ff ff ff 3f" << endl;
                            }
                        }
                        mut.ReleaseBuffer();

                        cout << "Writing..." << endl;
                        DBDataBuilder builder(cap.captured);
                        desktop.SetRecord(dbId, target, builder);
                        cout << "*** WRITTEN ***" << endl;
                        break;
                    }
                }
                if (target >= 0) break;
            }
        }

    } catch (exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
