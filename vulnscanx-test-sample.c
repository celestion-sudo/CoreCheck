/* test_vulnerable.c - Intentionally vulnerable code for testing VulnScanX */


#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Vulnerable: gets() - removed in C11, no bounds checking */
void vulnerable_gets() {
    char buffer[64];
    printf("Enter text: ");
    gets(buffer);  /* BIN-010-gets: CRITICAL */
    printf("You entered: %s\n", buffer);
}

/* Vulnerable: strcpy without bounds checking */
void vulnerable_strcpy(char *input) {
    char buffer[64];
    strcpy(buffer, input);  /* BIN-010-strcpy: HIGH */
    printf("Copied: %s\n", buffer);
}

/* Vulnerable: sprintf can overflow */
void vulnerable_sprintf(int value) {
    char buffer[16];
    sprintf(buffer, "Value is: %d", value);  /* BIN-010-sprintf: HIGH */
    printf("%s\n", buffer);
}

/* Vulnerable: system() with user input */
void vulnerable_system(char *command) {
    system(command);  /* SRC: Command injection */
}

/* Vulnerable: malloc without null check */
void vulnerable_malloc() {
    char *data = malloc(1024);
    /* Missing: if (data == NULL) return; */
    strcpy(data, "test");  /* Could crash if malloc failed */
}

/* Vulnerable: hardcoded password */
void authenticate() {
    char *password = "secret123";  /* Hardcoded secret */
    char input[64];
    printf("Password: ");
    scanf("%s", input);  /* Unsafe scanf */
    
    if (strcmp(input, password) == 0) {
        printf("Access granted\n");
    }
}

/* Vulnerable: tempnam instead of mkstemp */
void create_temp() {
    char *path = tempnam("/tmp", "prefix");  /* Race condition prone */
    printf("Temp: %s\n", path);
}

/* Missing: stack canary test function */
void no_canary_test() {
    char buf[256];
    strcpy(buf, "test");  /* If compiled without -fstack-protector */
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <command>\n", argv[0]);
        return 1;
    }
    
    vulnerable_system(argv[1]);
    
    return 0;
}