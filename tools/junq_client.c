#include <stdio.h>
#include <string.h>

#include "junq/junq.h"

static void print_help(void)
{
    puts("junq-client — messaging client (network core scaffold)\n"
         "\n"
         "Usage: junq-client [--help] [--version]\n"
         "\n"
         "This build contains the core library, roles and loopback transport.\n"
         "Send/receive and onion routing arrive in later stages.\n"
         "See docs/14-network-core-plan.md.");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--help") == 0) {
        print_help();
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        printf("junq-client %s\n", JUNQ_VERSION_STRING);
        return 0;
    }
    puts("junq-client: network core scaffold (send/receive pending)");
    return 0;
}
