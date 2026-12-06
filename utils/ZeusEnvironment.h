#pragma once
#include <string>

// We upgrade from a boolean to a strict Enum for multi-engine support
enum class ZeusEngineFlavor
{
    VanillaHLDS,
    ReHLDS,
    Xash3D,
    Svengine
};

// Global state variable - accessible across the entire Zeus framework
extern ZeusEngineFlavor g_eEngineFlavor;

namespace ZeusEnvironment
{
    // The master standalone detection function
    ZeusEngineFlavor DetectEngineFlavor();

    // Converts an engine flavor enum value to its gamedata directory identifier.
    std::string GetFlavorString(ZeusEngineFlavor eFlavor);
}