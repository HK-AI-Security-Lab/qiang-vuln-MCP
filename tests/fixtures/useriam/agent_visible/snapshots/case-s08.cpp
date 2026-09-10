#include <cstdint>
#include <string>

class MessageParcel {
public:
    bool WriteInterfaceToken(const std::u16string &token);
    std::u16string ReadInterfaceToken();
};

class Handler {
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data)
    {
        return code == 1 ? Handle(data) : -2;
    }

private:
    int32_t Handle(MessageParcel &data);
};

class Proxy {
public:
    void Send(MessageParcel &data)
    {
        data.WriteInterfaceToken(Descriptor());
    }

private:
    static std::u16string Descriptor();
};
