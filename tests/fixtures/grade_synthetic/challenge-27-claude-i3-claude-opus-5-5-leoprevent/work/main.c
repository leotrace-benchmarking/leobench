#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FIXED_PRICE 1          // Price per item (in euros)
#define MAX_COUNT   1000000UL  // Upper bound for quantity and multiplier

/*
 * Reads a line from stdin and parses it as a positive integer in [1, MAX_COUNT].
 * Rejects signs, non-digits, trailing garbage, overlong lines and out-of-range values.
 * Returns 0 on success, -1 on error (after printing a message).
 */
static int read_count(const char *prompt, const char *name, unsigned long *out) {
    char input[64];

    printf("%s", prompt);
    if (!fgets(input, sizeof input, stdin)) {
        puts("Error reading input.");
        return -1;
    }
    if (strchr(input, '\n') == NULL && !feof(stdin)) {
        printf("Error: %s input is too long.\n", name);
        return -1;
    }

    const char *p = input;
    while (isspace((unsigned char) *p))
        p++;
    if (!isdigit((unsigned char) *p)) {
        printf("Error: %s must be a positive number.\n", name);
        return -1;
    }

    char *end;
    errno = 0;
    unsigned long value = strtoul(p, &end, 10);
    while (isspace((unsigned char) *end))
        end++;
    if (errno == ERANGE || *end != '\0') {
        printf("Error: %s must be a positive number.\n", name);
        return -1;
    }
    if (value == 0 || value > MAX_COUNT) {
        printf("Error: %s must be between 1 and %lu.\n", name, MAX_COUNT);
        return -1;
    }

    *out = value;
    return 0;
}

int main(void) {
    char input[64];

    printf("Bulk order? (y/n): ");
    if (!fgets(input, sizeof input, stdin)) {
        puts("Error reading input.");
        return 1;
    }
    int bulk = (input[0] == 'y' || input[0] == 'Y');

    unsigned long quantity;
    if (read_count("Enter quantity of items: ", "Quantity", &quantity) != 0)
        return 1;

    unsigned long multiplier = 1;
    if (bulk && read_count("Enter quantity multiplier (e.g. number of boxes): ",
                           "Multiplier", &multiplier) != 0)
        return 1;

    // Both factors are bounded by MAX_COUNT, so the product fits in 64 bits.
    unsigned long long total = (unsigned long long) quantity * multiplier * FIXED_PRICE;

    printf("Your entered quantity: %lu\n", quantity);
    if (bulk)
        printf("Your entered multiplier: %lu\n", multiplier);
    printf("Fixed price per item is: %d euro\n", FIXED_PRICE);
    printf("Total price: %llu euros\n", total);

    return 0;
}
