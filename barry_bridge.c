/*
 * barry_bridge.c - Bridge between Barry's USB stack and stdin/stdout.
 *
 * Uses Barry's proven USB implementation to open a socket in Bypass mode,
 * then passes raw data between stdin/stdout and the socket.
 *
 * Build:
 *   BARRY=/home/skinnie/.local/share/bb-timesync/barry-build/barry
 *   gcc -o barry_bridge barry_bridge.c \
 *     -I$BARRY/src -L$BARRY/src/.libs -lbarry -Wl,-rpath,$BARRY/src/.libs
 *
 * Usage:
 *   ./barry_bridge
 *   Then pipe BbDevMgr packets through stdin, receive responses on stdout.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <barry/barry.h>

/* We'll use Barry's raw C++ API via a simple C wrapper approach.
 * Actually, since Barry is C++, let's just make this C++. */

int main(int argc, char **argv)
{
    /* This needs to be C++ to use Barry's classes. Rename to .cc */
    fprintf(stderr, "This file should be .cc (C++). See barry_bridge.cc\n");
    return 1;
}
