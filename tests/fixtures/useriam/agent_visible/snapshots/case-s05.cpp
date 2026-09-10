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
        if (data.ReadInterfaceToken() != Descriptor()) {
            return -1;
        }
        return code == 1 ? Handle(data) : -2;
    }

private:
    static std::u16string Descriptor();
    int32_t Handle(MessageParcel &data);
};
