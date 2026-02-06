#pragma once
#include "inject_method_base.h"
#include <map>
#include <functional>

enum class InjectType { unknown = 0, remotethread = 1, apc = 2, entrypoint = 3, memorythreadx64 = 4, memoryapcx64 = 5 };

class InjectMethodFactory {
private:
    using Creator = std::function<std::unique_ptr<InjectMethodBase>()>;
    static std::map<InjectType, Creator> registry_;

public:
    static bool Register(InjectType type, Creator creator) {
        registry_[type] = std::move(creator);
        return true;
    }

    static std::unique_ptr<InjectMethodBase> CreateMethod(InjectType type) {
        auto it = registry_.find(type);
        if (it != registry_.end()) {
            return it->second();
        }
        return nullptr;
    }
};

#define REGISTER_INJECT_METHOD(Type, Class) \
    static bool _reg_##Class = InjectMethodFactory::Register( \
        InjectType::Type, []() { return std::make_unique<Class>(); });
