#include <cstring>

void copy_label(char *destination, const char *label)
{
    std::strcpy(destination, label);
}

std::size_t safe_label_length(const char *label)
{
    return std::strlen(label);
}
