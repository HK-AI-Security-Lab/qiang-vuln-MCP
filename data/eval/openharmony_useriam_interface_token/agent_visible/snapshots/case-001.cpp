/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0.
 */
#include <message_parcel.h>
#include "coauth_hilog_wrapper.h"
#include "coauth_info_define.h"
#include "query_callback_stub.h"

namespace OHOS {
namespace UserIAM {
namespace AuthResPool {
int32_t QueryCallbackStub::OnRemoteRequest(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    switch (code) {
        case static_cast<int32_t>(IQueryCallback::COAUTH_QUERY_RESULT):
            return OnResultStub(data, reply);
        default:
            return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
    }
}
} // namespace AuthResPool
} // namespace UserIAM
} // namespace OHOS
