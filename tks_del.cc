// tks_del - Barry-based DELETE_RECORD (0x52) via Desktop::DeleteRecord.
//
// Build:
//   BARRY=/home/skinnie/.local/share/bb-timesync/barry-build/barry
//   g++ -o tks_del tks_del.cc -I$BARRY -L$BARRY/src/.libs -lbarry -Wl,-rpath,$BARRY/src/.libs
//
// Usage: tks_del <dbId_hex> <stateTableIndex>
#include <barry/barry.h>
#include <barry/m_desktop.h>
#include <iostream>
using namespace Barry;
using namespace std;

int main(int argc, char **argv)
{
    if (argc < 3) {
        cerr << "Usage: " << argv[0] << " <dbId_hex> <stateTableIndex>" << endl;
        return 2;
    }
    unsigned int dbId = (unsigned int)strtoul(argv[1], NULL, 16);
    unsigned int index = (unsigned int)strtoul(argv[2], NULL, 10);

    try {
        Barry::Init(false);
        Barry::Probe probe;
        int activeDevice = probe.FindActive(0);
        if (activeDevice == -1) {
            cerr << "No device found" << endl;
            return 1;
        }
        Barry::Controller con(probe.Get(activeDevice));
        Barry::Mode::Desktop desktop(con);
        desktop.Open("");
        cout << "tks_del: dbId=" << hex << dbId << dec << " index=" << index << endl;
        desktop.DeleteRecord(dbId, index);
        cout << "tks_del: DELETE SUCCEEDED" << endl;
    }
    catch (exception &e) {
        cerr << "tks_del: Exception: " << e.what() << endl;
        return 1;
    }
    return 0;
}
