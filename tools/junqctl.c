#include <stdio.h>
#include <string.h>

#include "junq/junq.h"

static void print_help(void)
{
    puts("junqctl — local status and diagnostics (scaffold)\n"
         "\n"
         "Usage: junqctl [--help] [--version]\n"
         "\n"
         "Local status commands are planned after the network core and CLI\n"
         "client exist.");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--help") == 0) {
        print_help();
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        printf("junqctl %s\n", JUNQ_VERSION_STRING);
        return 0;
    }
    puts("junqctl: diagnostics scaffold (no daemon to query yet)");
    return 0;
}
