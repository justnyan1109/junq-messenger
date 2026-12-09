#include <stdio.h>
#include <string.h>

#include "junq/junq.h"

static void print_help(void)
{
    puts("junq-node — service node (network core scaffold)\n"
         "\n"
         "Usage: junq-node [--help] [--version]\n"
         "\n"
         "This build contains the core library, roles and loopback transport.\n"
         "The jnet adapter is not built: third_party/jnet snapshot is missing.\n"
         "See docs/15-jnet-gaps.md.");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--help") == 0) {
        print_help();
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        printf("junq-node %s\n", JUNQ_VERSION_STRING);
        return 0;
    }
    puts("junq-node: network core scaffold (jnet adapter pending)");
    return 0;
}
