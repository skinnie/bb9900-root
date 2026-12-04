// Dump Handheld Key Store to find code signing keys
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

void hexdump(const unsigned char *d, size_t len, size_t maxlines = 8) {
    for (size_t i = 0; i < len && i/16 < maxlines; i++) {
        if (i % 16 == 0) cout << "    " << hex << setw(4) << setfill('0') << i << ": ";
        cout << hex << setw(2) << setfill('0') << (unsigned)d[i] << " ";
        if (i % 16 == 15 || i == len - 1) {
            // Print ASCII
            int pos = i - (i % 16);
            int end = (i % 16 == 15) ? i : i;
            int pad = 15 - (i % 16);
            for (int p = 0; p < pad; p++) cout << "   ";
            cout << " |";
            for (int j = pos; j <= end; j++) {
                char c = d[j];
                cout << (char)((c >= 0x20 && c < 0x7f) ? c : '.');
            }
            cout << "|" << endl;
        }
    }
    if (len > maxlines * 16)
        cout << "    ... (" << len << " bytes total)" << endl;
}

int main(int argc, char *argv[])
{
    string action = argc > 1 ? argv[1] : "dump";
    int max_records = argc > 2 ? atoi(argv[2]) : 10;

    try {
        Init();
        Probe probe;
        if (probe.GetCount() == 0) { cerr << "No device" << endl; return 1; }
        Controller con(probe.Get(0));
        Mode::Desktop desktop(con);
        desktop.Open();

        string dbname = "Handheld Key Store";
        if (action == "dump-options") dbname = "Options";

        unsigned int dbId = desktop.GetDBID(dbname);
        RecordStateTable rst;
        desktop.GetRecordStateTable(dbId, rst);
        cout << dbname << " records: " << rst.StateMap.size() << endl;

        int count = 0;
        for (auto &p : rst.StateMap) {
            if (count >= max_records) {
                cout << "\n  ... (" << rst.StateMap.size() - count << " more records)" << endl;
                break;
            }
            cout << "\n  idx=" << p.first << " id=0x" << hex << p.second.RecordId << dec << endl;
            CaptureParser cap;
            desktop.GetRecord(dbId, p.first, cap);
            if (!cap.got) continue;
            const Data &raw = cap.captured.GetData();
            size_t off = cap.captured.GetOffset();
            size_t len = raw.GetSize() - off;
            hexdump(raw.GetData() + off, len, 6);
            count++;
        }

        // Test write
        if (action == "test-write") {
            cout << "\nTesting write to " << dbname << "..." << endl;
            auto it = rst.StateMap.begin();
            CaptureParser cap;
            desktop.GetRecord(dbId, it->first, cap);
            if (cap.got) {
                try {
                    DBDataBuilder builder(cap.captured);
                    desktop.SetRecord(dbId, it->first, builder);
                    cout << "  Write OK!" << endl;
                } catch (exception &e) {
                    cerr << "  Write FAILED: " << e.what() << endl;
                }
            }
        }

    } catch (exception &e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
