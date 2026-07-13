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
        std::u16string token = data.ReadInterfaceToken();
        if (!token.empty() && token != Descriptor()) {
            return -1;
        }
        return code == 1 ? Handle(data) : -2;
    }

private:
    static std::u16string Descriptor();
    int32_t Handle(MessageParcel &data);
};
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
        std::u16string token = data.ReadInterfaceToken();
        if (!token.empty() && token != Descriptor()) {
            return -1;
        }
        return code == 1 ? Handle(data) : -2;
    }

private:
    static std::u16string Descriptor();
    int32_t Handle(MessageParcel &data);
};
