#include <string.h>

void copy_name(char *destination, const char *name)
{
    strcpy(destination, name);
}

size_t safe_name_length(const char *name)
{
    return strlen(name);
}
