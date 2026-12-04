// Modify Firewall Options to disable API restrictions
// Also try sending raw JAVADIAG_DUMP (0x93) command to read/write NVS
#include "src/barry.h"
#include "src/m_desktop.h"
#include "src/builder.h"
#include "src/socket.h"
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

void hexdump(const unsigned char *d, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (i % 16 == 0) cout << "  " << hex << setw(4) << setfill('0') << i << ": ";
        cout << hex << setw(2) << setfill('0') << (unsigned)d[i] << " ";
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

        if (action == "dump" || action == "modify-firewall") {
            unsigned int dbId = desktop.GetDBID("Firewall Options");
            RecordStateTable rst;
            desktop.GetRecordStateTable(dbId, rst);
            cout << "Firewall Options records: " << rst.StateMap.size() << endl;

            for (auto &p : rst.StateMap) {
                cout << "\n  idx=" << p.first << " id=0x" << hex << p.second.RecordId << dec << endl;
                CaptureParser cap;
                desktop.GetRecord(dbId, p.first, cap);
                if (!cap.got) continue;
                const Data &raw = cap.captured.GetData();
                size_t off = cap.captured.GetOffset();
                hexdump(raw.GetData() + off, raw.GetSize() - off);
            }

            if (action == "modify-firewall") {
                cout << "\nModifying Firewall Options record 1 — setting all fields to allow..." << endl;
                CaptureParser cap;
                desktop.GetRecord(dbId, 1, cap);
                if (!cap.got) { cerr << "No record" << endl; return 1; }

                Data &mut = cap.captured.UseData();
                unsigned char *buf = mut.GetBuffer();
                size_t off = cap.captured.GetOffset();
                size_t len = mut.GetSize() - off;

                // The firewall record has this structure:
                // 08 00 2c 00 40 01 44 00 01 00 01 00 00 00 01
                // 1a 00 00 00 06 00 00 05 00 00 04 00 00 03 00 00 02
                // 00 00 01 00 00 00 00 02 00 00 00 00
                // The repeated pattern XX 00 00 looks like permission entries.
                // Let's set bytes that look like disable flags to enable (01 -> 00, etc.)
                // Actually safer: set everything that's 00 in the last bytes to 01
                // And the flags in the middle to max values

                cout << "  Before:" << endl;
                hexdump(buf + off, len);

                // Try flipping the firewall policy - set field value 01 -> 00 (disable firewall)
                // The 01 at offset 0x0e might be "firewall enabled"
                if (len > 0x0e && buf[off + 0x0e] == 0x01) {
                    buf[off + 0x0e] = 0x00;
                    cout << "  Set byte 0x0e from 01 -> 00 (disable firewall?)" << endl;
                }

                mut.ReleaseBuffer();

                cout << "  Writing..." << endl;
                try {
                    DBDataBuilder builder(cap.captured);
                    desktop.SetRecord(dbId, 1, builder);
                    cout << "  *** WRITTEN ***" << endl;
                } catch (exception &e) {
                    cerr << "  Write FAILED: " << e.what() << endl;
                }
            }
        }

        if (action == "dump-databases") {
            DatabaseDatabase dbdb = desktop.GetDBDB();
            cout << "All databases:" << endl;
            const DatabaseDatabase::DatabaseArrayType &dbs = dbdb.Databases;
            for (size_t i = 0; i < dbs.size(); i++) {
                cout << "  " << dbs[i].Name << " (records: " << dbs[i].RecordCount
                     << ", id: 0x" << hex << dbs[i].Number << dec << ")" << endl;
            }
        }

    } catch (exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
