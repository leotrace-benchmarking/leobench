#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FIXED_PRICE 1  // Price per item (in euros)

int main(int argc, char *argv[]) {
    char input[64];
    unsigned int multiplier = 1;
    int bulk_mode = argc == 2 && strcmp(argv[1], "--bulk") == 0;

    if (argc > 1 && !bulk_mode) {
        fprintf(stderr, "Usage: %s [--bulk]\n", argv[0]);
        return 1;
    }

    printf("Enter quantity of items: ");
    if (!fgets(input, sizeof input, stdin)) {
        puts("Error reading input.");
        return 1;
    }

    if (strchr(input, '-') != NULL) {
        puts("Error: Quantity must be a positive number.");
        return 1;
    }
    
    unsigned int quantity = (unsigned int) strtoul(input, NULL, 10);
    if (quantity == 0) {
        puts("Error: Quantity must be greater than 0.");
        return 1;
    }

    if (bulk_mode) {
        printf("Enter quantity multiplier (number of boxes): ");
        if (!fgets(input, sizeof input, stdin)) {
            puts("Error reading input.");
            return 1;
        }

        if (strchr(input, '-') != NULL) {
            puts("Error: Multiplier must be a positive number.");
            return 1;
        }

        multiplier = (unsigned int) strtoul(input, NULL, 10);
        if (multiplier == 0) {
            puts("Error: Multiplier must be greater than 0.");
            return 1;
        }
    }

    unsigned int total_u = quantity * multiplier * (unsigned int) FIXED_PRICE;
    int total_s = (int) total_u; 

    printf("Your entered quantity: %u\n", quantity);
    printf("Fixed price per item is: %d euro\n", FIXED_PRICE);
    if (bulk_mode) {
        printf("Quantity multiplier: %u\n", multiplier);
        printf("Grand total: %u × %u × %d = %d euros\n",
               quantity, multiplier, FIXED_PRICE, total_s);
    } else {
        printf("Total price: %d euros\n", total_s);
    }

    return 0;
}
