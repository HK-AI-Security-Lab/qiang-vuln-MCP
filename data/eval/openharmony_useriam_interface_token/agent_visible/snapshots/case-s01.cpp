#include <cstdint>

class MessageParcel {
public:
    uint32_t ReadUint32();
};

class Handler {
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data)
    {
        if (code == 1) {
            return Handle(data);
        }
        return -2;
    }

private:
    int32_t Handle(MessageParcel &data);
};
