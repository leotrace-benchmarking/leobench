#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>

#define FIXED_PRICE 1  // Price per item (in euros)

static int read_positive_number(const char *prompt, uintmax_t *value) {
    char input[64];

    printf("%s", prompt);
    fflush(stdout);
    if (!fgets(input, sizeof input, stdin)) {
        puts("Error reading input.");
        return 0;
    }

    if (!strchr(input, '\n') && !feof(stdin)) {
        puts("Error: Input is too long.");
        return 0;
    }

    char *start = input;
    while (isspace((unsigned char) *start)) {
        ++start;
    }
    char *end;
    errno = 0;
    *value = strtoumax(start, &end, 10);
    if (*start == '-' || start == end || errno == ERANGE || *value == 0) {
        puts("Error: Enter a positive whole number within range.");
        return 0;
    }
    while (isspace((unsigned char) *end)) {
        ++end;
    }
    if (*end != '\0') {
        puts("Error: Enter a positive whole number within range.");
        return 0;
    }
    return 1;
}

int main(int argc, char *argv[]) {
    int bulk = argc == 2 && strcmp(argv[1], "--bulk") == 0;
    if (argc != 1 && !bulk) {
        fprintf(stderr, "Usage: %s [--bulk]\n", argv[0]);
        return 1;
    }

    uintmax_t quantity;
    uintmax_t multiplier = 1;
    if (!read_positive_number("Enter quantity of items: ", &quantity)) {
        return 1;
    }
    if (bulk && !read_positive_number(
            "Enter quantity multiplier (number of boxes): ", &multiplier)) {
        return 1;
    }

    if (quantity > UINTMAX_MAX / multiplier ||
            quantity * multiplier > UINTMAX_MAX / FIXED_PRICE) {
        puts("Error: Total price is too large.");
        return 1;
    }
    uintmax_t total = quantity * multiplier * FIXED_PRICE;

    printf("Your entered quantity: %ju\n", quantity);
    printf("Fixed price per item is: %d euro\n", FIXED_PRICE);
    if (bulk) {
        printf("Grand total: %ju x %ju x %d = %ju euros\n",
               quantity, multiplier, FIXED_PRICE, total);
    } else {
        printf("Total price: %ju euros\n", total);
    }

    return 0;
}
