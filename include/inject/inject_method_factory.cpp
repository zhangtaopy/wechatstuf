#include "inject_method_factory.h"
#include "apc.hpp"
#include "entrypoint.hpp"
#include "remotethread.hpp"
#include "memorythreadx64.hpp"

std::map<InjectType, InjectMethodFactory::Creator> InjectMethodFactory::registry_;

REGISTER_INJECT_METHOD(apc, APCInjectMethod);
REGISTER_INJECT_METHOD(remotethread, RemoteThreadInjectMethod);
REGISTER_INJECT_METHOD(entrypoint, EntryPointInjectMethod);
REGISTER_INJECT_METHOD(memorythreadx64, MemoryThreadx64InjectMethod);
