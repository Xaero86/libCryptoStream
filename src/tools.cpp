#include "tools.h"

std::size_t InStreamSize(std::istream &in) noexcept
{
    std::size_t currentInPos = in.tellg();
    in.seekg(0, std::istream::end);
    std::size_t endInPos = in.tellg();
    in.seekg(currentInPos, std::istream::beg);
    
    if (in.fail()) {
        return -1;
    }
    return endInPos - currentInPos;
}
