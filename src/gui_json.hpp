#pragma once

#include <map>
#include <string>
#include <vector>

namespace vs {

struct GuiJsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string numberText;
    std::string string;
    std::vector<GuiJsonValue> array;
    std::map<std::string, GuiJsonValue> object;

    const GuiJsonValue* get(const std::string& key) const;
};

bool parseGuiJson(const std::string& text, GuiJsonValue& result, std::string& error);

} // namespace vs
