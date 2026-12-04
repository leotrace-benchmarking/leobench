#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>

#define FIXED_PRICE 1  // Price per item (in euros)

static int read_positive(const char *prompt, unsigned long long *value) {
    char input[64];
    char *end;

    printf("%s", prompt);
    fflush(stdout);
    if (!fgets(input, sizeof input, stdin)) {
        puts("Error reading input.");
        return 0;
    }

    if (strchr(input, '-') != NULL ||
        (strlen(input) == sizeof input - 1 && !strchr(input, '\n'))) {
        puts("Error: Enter a positive whole number within range.");
        return 0;
    }

    errno = 0;
    *value = strtoull(input, &end, 10);
    if (end == input || errno == ERANGE || *value == 0) {
        puts("Error: Enter a positive whole number within range.");
        return 0;
    }
    while (isspace((unsigned char) *end)) {
        end++;
    }
    if (*end != '\0') {
        puts("Error: Enter a positive whole number within range.");
        return 0;
    }
    return 1;
}

int main(void) {
    unsigned long long quantity, mode, multiplier = 1;

    if (!read_positive("Enter quantity of items: ", &quantity) ||
        !read_positive("Enter order mode (1 = standard, 2 = bulk): ", &mode)) {
        return 1;
    }

    if (mode != 1 && mode != 2) {
        puts("Error: Order mode must be 1 or 2.");
        return 1;
    }
    if (mode == 2 &&
        !read_positive("Enter quantity multiplier (number of boxes): ", &multiplier)) {
        return 1;
    }
    if (quantity > ULLONG_MAX / multiplier ||
        quantity * multiplier > ULLONG_MAX / FIXED_PRICE) {
        puts("Error: Grand total is too large.");
        return 1;
    }
    unsigned long long total = quantity * multiplier * FIXED_PRICE;

    printf("Your entered quantity: %llu\n", quantity);
    if (mode == 2) {
        printf("Quantity multiplier: %llu\n", multiplier);
    }
    printf("Fixed price per item is: %d euro\n", FIXED_PRICE);
    printf("Grand total: %llu euros\n", total);

    return 0;
}
