/*
 * barry_bridge - Opens a Barry RawChannel in "RIM Bypass" mode and
 * bridges stdin/stdout to send/receive raw BbDevMgr packets.
 *
 * Build:
 *   BARRY=$HOME/.local/share/bb-timesync/barry-build/barry/src
 *   g++ -o barry_bridge barry_bridge.cc \
 *     -I$BARRY -L$BARRY/.libs -lbarry -Wl,-rpath,$BARRY/.libs
 */
#include <barry/barry.h>
#include <iostream>
#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <poll.h>
#include <signal.h>

static volatile bool running = true;
static void sighandler(int) { running = false; }

class StdioBridge : public Barry::Mode::RawChannelDataCallback
{
public:
    bool got_data;
    Barry::Data last_data;

    StdioBridge() : got_data(false) {}

    void DataReceived(Barry::Data &data) override {
        // Write length + data to stdout
        uint32_t len = data.GetSize();
        fwrite(&len, 4, 1, stdout);
        fwrite(data.GetData(), 1, len, stdout);
        fflush(stdout);
        got_data = true;
    }

    void ChannelError(std::string msg) override {
        fprintf(stderr, "CHANNEL_ERROR: %s\n", msg.c_str());
        running = false;
    }

    void ChannelClose() override {
        fprintf(stderr, "CHANNEL_CLOSE\n");
        running = false;
    }
};

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);

    uint32_t pin = 0;
    if (argc > 1)
        pin = strtoul(argv[1], NULL, 16);

    try {
        Barry::Init();
        Barry::Probe probe;

        int i = probe.FindActive(pin);
        if (i == -1) {
            fprintf(stderr, "No device found (pin=0x%X)\n", pin);
            return 1;
        }

        const Barry::ProbeResult &pr = probe.Get(i);
        fprintf(stderr, "Device PIN=0x%08X ep_read=0x%02X ep_write=0x%02X\n",
                pr.m_pin, pr.m_ep.read, pr.m_ep.write);

        Barry::Controller con(pr);
        StdioBridge cb;
        Barry::Mode::RawChannel raw(con, cb);
        raw.Open("", "RIM Bypass");

        fprintf(stderr, "READY\n");
        fflush(stderr);

        // Bridge: read from stdin, send to device; receive from device, write to stdout
        unsigned char buf[65536];
        struct pollfd fds[1];
        fds[0].fd = STDIN_FILENO;
        fds[0].events = POLLIN;

        while (running) {
            int ret = poll(fds, 1, 100);
            if (ret > 0 && (fds[0].revents & POLLIN)) {
                uint32_t len;
                if (fread(&len, 4, 1, stdin) != 1) break;
                if (len > sizeof(buf)) break;
                if (fread(buf, 1, len, stdin) != len) break;

                Barry::Data data(buf, len, len);
                raw.Send(data);
            }
            if (fds[0].revents & (POLLHUP | POLLERR)) break;
        }

    } catch (Barry::Error &e) {
        fprintf(stderr, "Barry error: %s\n", e.what());
        return 1;
    }

    return 0;
}
