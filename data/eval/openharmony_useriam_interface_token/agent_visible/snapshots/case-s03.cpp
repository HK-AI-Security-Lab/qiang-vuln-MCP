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
        if (code != 1) {
            return -2;
        }
        int32_t result = Handle(data);
        if (data.ReadInterfaceToken() != Descriptor()) {
            return -1;
        }
        return result;
    }

private:
    static std::u16string Descriptor();
    int32_t Handle(MessageParcel &data);
};
