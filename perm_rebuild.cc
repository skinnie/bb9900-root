// Rebuild Application Permissions database with modified Record 1
// Strategy: ClearDatabase, then AddRecord for all records (Record 1 with full perms)
#include <time.h>
#include <ctime>
#include <barry/barry.h>
#include <iostream>
#include <cstring>
#include <iomanip>
#include <vector>

using namespace std;
using namespace Barry;

class MultiBuilder : public Barry::Builder {
    vector<pair<vector<unsigned char>, uint32_t>> m_records;
    size_t m_index;
public:
    MultiBuilder() : m_index(0) {}

    void AddRec(const unsigned char *body, size_t bodySize, uint32_t uniqueId) {
        m_records.push_back({vector<unsigned char>(body, body + bodySize), uniqueId});
    }

    bool BuildRecord(DBData &data, size_t &offset, const IConverter *ic) override {
        if (m_index >= m_records.size()) return false;

        auto &[body, uid] = m_records[m_index++];

        data.SetVersion(DBData::REC_VERSION_1);
        data.SetDBName("Application Permissions");
        data.SetIds(0x01, uid);
        data.SetOffset(offset);

        size_t total = offset + body.size();
        unsigned char *buf = data.UseData().GetBuffer(total);
        memcpy(buf + offset, body.data(), body.size());
        data.UseData().ReleaseBuffer(total);
        return true;
    }

    bool FetchRecord(DBData &data, const IConverter *ic) override {
        size_t off = 0;
        return BuildRecord(data, off, ic);
    }

    bool EndOfFile() const override { return m_index >= m_records.size(); }

    size_t Count() const { return m_records.size(); }
};

// Build a permission record body from SHA-1 and permission values
static vector<unsigned char> make_body(
    const unsigned char sha1[20],
    uint32_t perm1, uint32_t perm2, uint32_t perm3,
    uint64_t perm4, uint64_t perm5, uint64_t perm6)
{
    vector<unsigned char> b;
    // Format/flags
    b.push_back(0x02); b.push_back(0x00); b.push_back(0xFF);
    // SHA-1 field
    b.push_back(0x09); b.push_back(0x00); b.push_back(0x14);
    b.insert(b.end(), sha1, sha1 + 20);
    // Separator
    b.push_back(0x00); b.push_back(0x02); b.push_back(0x00);
    b.push_back(0x07); b.push_back(0x01); b.push_back(0x00);
    // Perm1 (field 1, 4 bytes LE)
    b.push_back(0x04); b.push_back(0x00); b.push_back(0x01);
    b.push_back(perm1 & 0xFF); b.push_back((perm1>>8)&0xFF);
    b.push_back((perm1>>16)&0xFF); b.push_back((perm1>>24)&0xFF);
    // Perm2
    b.push_back(0x04); b.push_back(0x00); b.push_back(0x02);
    b.push_back(perm2 & 0xFF); b.push_back((perm2>>8)&0xFF);
    b.push_back((perm2>>16)&0xFF); b.push_back((perm2>>24)&0xFF);
    // Perm3
    b.push_back(0x04); b.push_back(0x00); b.push_back(0x03);
    b.push_back(perm3 & 0xFF); b.push_back((perm3>>8)&0xFF);
    b.push_back((perm3>>16)&0xFF); b.push_back((perm3>>24)&0xFF);
    // Perm4 (field 4, 8 bytes)
    b.push_back(0x08); b.push_back(0x00); b.push_back(0x04);
    for (int i = 0; i < 8; i++) b.push_back((perm4 >> (i*8)) & 0xFF);
    // Perm5
    b.push_back(0x08); b.push_back(0x00); b.push_back(0x05);
    for (int i = 0; i < 8; i++) b.push_back((perm5 >> (i*8)) & 0xFF);
    // Perm6
    b.push_back(0x08); b.push_back(0x00); b.push_back(0x06);
    for (int i = 0; i < 8; i++) b.push_back((perm6 >> (i*8)) & 0xFF);
    return b;
}

int main(int argc, char *argv[])
{
    bool verbose = false;
    bool do_rebuild = false;
    bool do_clear_only = false;
    for (int i = 1; i < argc; i++) {
        string arg = argv[i];
        if (arg == "-v") verbose = true;
        else if (arg == "--rebuild") do_rebuild = true;
        else if (arg == "--clear-only") do_clear_only = true;
    }

    if (!do_rebuild && !do_clear_only) {
        cout << "Usage: perm_rebuild [--rebuild|--clear-only] [-v]" << endl;
        cout << "  --rebuild    Clear DB and restore all records with Record 1 modified" << endl;
        cout << "  --clear-only Clear DB only (dangerous! device may regenerate defaults)" << endl;
        return 0;
    }

    try {
        Barry::Init(verbose);

        Barry::Probe probe;
        int activeDevice = probe.FindActive(0);
        if (activeDevice == -1) {
            cerr << "No device found" << endl;
            return 1;
        }

        Barry::Controller con(probe.Get(activeDevice));
        Barry::Mode::Desktop desktop(con);
        desktop.Open("");

        unsigned int dbId = desktop.GetDBID("Application Permissions");
        cout << "DB ID: " << dbId << endl;

        if (do_clear_only) {
            cout << "Clearing Application Permissions database..." << endl;
            try {
                desktop.ClearDatabase(dbId);
                cout << "  ClearDatabase SUCCEEDED!" << endl;
            } catch (exception &e) {
                cout << "  ClearDatabase FAILED: " << e.what() << endl;
            }
        }

        if (do_rebuild) {
            cout << "PHASE 1: Clearing database..." << endl;
            try {
                desktop.ClearDatabase(dbId);
                cout << "  Cleared." << endl;
            } catch (exception &e) {
                cout << "  ClearDatabase FAILED: " << e.what() << endl;
                return 1;
            }

            cout << "PHASE 2: Adding records..." << endl;
            MultiBuilder builder;

            // Record 1: MODIFIED — unsigned modules with FULL permissions
            {
                unsigned char sha1[20] = {0};
                auto body = make_body(sha1,
                    0x35B3D866, 0x00000000, 0x3FFFFFFF, // P1, P2, P3=FULL
                    0x35B3D8660E800000ULL,               // P4
                    0x0000000000000000ULL,                // P5
                    0x3FFFFFFF73C00000ULL);               // P6
                builder.AddRec(body.data(), body.size(), 0x00000001);
            }

            // Records 2-5, 8-11, 14-19: Full-permission signing keys
            // (data from the backup)
            struct KeyRec {
                uint32_t uid;
                unsigned char sha1[20];
                uint32_t p1, p3;
                uint64_t p4, p6;
            };
            KeyRec fullPerms[] = {
                {0x4b8d0ca3, {0x00,0x00,0xf1,0x19,0xc4,0x2d,0xde,0x0e,0xa7,0xb9,0xd1,0x7f,0x9d,0x44,0x5b,0xb6,0x46,0xa5,0x58,0x15}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x4b8d0ca5, {0x00,0x00,0x73,0x09,0x01,0xde,0x18,0x6e,0x9a,0xd7,0xa8,0xb1,0x74,0x13,0xd7,0x85,0xfc,0x84,0x2b,0x30}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x4b8d0ca6, {0x00,0x00,0x70,0x24,0x7c,0x49,0x3e,0x41,0x95,0x46,0x93,0x1a,0xfa,0x0b,0x1b,0x27,0xf3,0xea,0xdb,0x66}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x4b8d0caa, {0x00,0x00,0x29,0x22,0xa9,0xa8,0x81,0xa5,0x4e,0x19,0x6c,0x18,0x0d,0x00,0x12,0xc6,0xe6,0xad,0x81,0x8f}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x518b8093, {0x00,0x00,0x5b,0x68,0xbc,0xc3,0x90,0x5c,0xea,0xa4,0x69,0x83,0x92,0xa1,0xd8,0x32,0xf9,0x77,0xf7,0xb6}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x1b55fcd4, {0x00,0x00,0x2c,0xd8,0x6b,0xcc,0x6b,0x4d,0x4e,0xda,0xcd,0x98,0x98,0xe1,0x8e,0x6a,0x42,0x80,0x1c,0x61}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x1b55fcd5, {0x00,0x00,0xfd,0x5f,0x05,0x30,0x51,0x6e,0x1f,0xbe,0x77,0x96,0xd9,0xf6,0x4a,0xc6,0xf1,0x84,0x7a,0xea}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x7b4ed4e4, {0x00,0x00,0x41,0xc6,0xc8,0xf7,0x37,0x55,0x39,0x0c,0x99,0x73,0xbf,0x4b,0xb0,0x1b,0x42,0xd6,0x5c,0x40}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x7b298c13, {0x00,0x00,0x1f,0xe7,0xae,0x71,0x11,0x64,0xb1,0xf9,0x68,0x37,0xa6,0x6d,0x76,0x96,0xe7,0xe2,0x89,0x36}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x1bfefc93, {0x00,0x00,0xe8,0x8e,0x06,0xda,0x8f,0x34,0xc7,0x2a,0xe7,0x87,0xa3,0xb2,0xcf,0xe0,0x3c,0x6a,0x12,0xee}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x79e15848, {0x00,0x00,0x55,0x41,0x8f,0x32,0x2a,0x36,0xcc,0x14,0x11,0x28,0x4a,0xaa,0xd7,0xf6,0x59,0x68,0x2e,0x11}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x79e15849, {0x00,0x00,0x42,0x7e,0xa0,0xed,0xb8,0xe5,0xda,0xa8,0xcb,0x1e,0xce,0xa9,0xa0,0xc1,0x12,0x2a,0x09,0x00}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x79e1584a, {0x00,0x00,0x4c,0x13,0x28,0x28,0xf5,0x5b,0x3f,0xad,0x59,0xcf,0x67,0xfa,0x7b,0x84,0x14,0x89,0x01,0x9a}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x0f71aa20, {0x00,0x00,0xd4,0x85,0xa8,0x29,0xfd,0xb0,0x2a,0x71,0xe4,0x48,0x4c,0xa2,0xc4,0x28,0x69,0xe2,0x0e,0xdf}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
                {0x38c0b9ab, {0x00,0x00,0xc7,0xa8,0x8c,0x62,0x74,0x91,0x0d,0xfc,0x5c,0x06,0x67,0x97,0x3a,0x93,0x42,0x29,0x71,0xb4}, 0x35B3D866, 0x3FFFFFFF, 0x35B3D8660E800000ULL, 0x3FFFFFFF73C00000ULL},
            };
            for (auto &k : fullPerms) {
                auto body = make_body(k.sha1, k.p1, 0, k.p3, k.p4, 0, k.p6);
                builder.AddRec(body.data(), body.size(), k.uid);
            }

            // Records 6-7: Limited permissions (0x06600000)
            KeyRec limited[] = {
                {0x4b8d0cab, {0x00,0x00,0x34,0x9e,0xd0,0xfc,0x36,0xa8,0xcf,0x6c,0x6e,0xc1,0xaf,0x05,0x2e,0xee,0xf2,0xdf,0x86,0xa0}, 0x35F3D864, 0x00066000, 0x35F3D8640F000000ULL, 0x0000000000000000ULL},
                {0x4b8d0cac, {0x00,0x00,0x7d,0x52,0x5e,0xcf,0x43,0x05,0x9a,0x50,0xa5,0x3e,0x12,0xbd,0x7d,0xb4,0xd5,0x06,0x08,0x89}, 0x35F3D864, 0x00066000, 0x35F3D8640F000000ULL, 0x0000000000000000ULL},
            };
            for (auto &k : limited) {
                auto body = make_body(k.sha1, k.p1, 0, k.p3, k.p4, 0, k.p6);
                builder.AddRec(body.data(), body.size(), k.uid);
            }

            // Records 12-13: Very limited permissions (0x60000000)
            KeyRec veryLimited[] = {
                {0x7b4ed8e3, {0x00,0x00,0x08,0xa5,0x12,0x02,0x6b,0xe1,0x32,0x9e,0x4a,0x57,0x0f,0x25,0x8e,0xdc,0x64,0x2f,0x8e,0x11}, 0x35F3F840, 0x60000000, 0x35F3F8400F000000ULL, 0x0000000000000000ULL},
                {0x7b298c12, {0x00,0x00,0x41,0xa8,0xcb,0xa1,0x5f,0xeb,0x6a,0x80,0xf6,0x27,0x88,0x5c,0x08,0x29,0xe5,0x8d,0x8f,0xda}, 0x35F3F840, 0x60000000, 0x35F3F8400F000000ULL, 0x0000000000000000ULL},
            };
            for (auto &k : veryLimited) {
                auto body = make_body(k.sha1, k.p1, 0, k.p3, k.p4, 0, k.p6);
                builder.AddRec(body.data(), body.size(), k.uid);
            }

            cout << "Adding " << builder.Count() << " records..." << endl;

            int added = 0;
            while (true) {
                try {
                    desktop.AddRecord(dbId, builder);
                    added++;
                    if (added % 5 == 0) cout << "  Added " << added << " records..." << endl;
                } catch (exception &e) {
                    // Check if it's end of data or actual error
                    string err = e.what();
                    if (err.find("code: ") != string::npos) {
                        cout << "  Error at record " << (added+1) << ": " << err << endl;
                        break;
                    }
                    break; // end of records
                }
            }

            cout << "  Total added: " << added << " of " << builder.Count() << endl;
        }

        cout << "Done." << endl;
    }
    catch (exception &e) {
        cerr << "Exception: " << e.what() << endl;
        return 1;
    }

    return 0;
}
