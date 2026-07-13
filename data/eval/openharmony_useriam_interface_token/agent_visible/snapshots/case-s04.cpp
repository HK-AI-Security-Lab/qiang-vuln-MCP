#include <cstdint>
#include <string>

class MessageParcel {
public:
    std::u16string ReadInterfaceToken();
};

class Handler {
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data)
    {
        if (code == 1) {
            if (data.ReadInterfaceToken() != Descriptor()) {
                return -1;
            }
            return HandleFirst(data);
        }
        if (code == 2) {
            return HandleSecond(data);
        }
        return -2;
    }

private:
    static std::u16string Descriptor();
    int32_t HandleFirst(MessageParcel &data);
    int32_t HandleSecond(MessageParcel &data);
};
