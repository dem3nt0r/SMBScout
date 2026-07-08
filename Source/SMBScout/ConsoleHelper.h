#pragma once

#include <Windows.h>
#include <cstdarg>
#include <cstdio>

enum class ConsoleColor : WORD
{
    Default = 7,

    Black = 0,
    Blue = FOREGROUND_BLUE,
    Green = FOREGROUND_GREEN,
    Red = FOREGROUND_RED,

    Cyan = FOREGROUND_GREEN | FOREGROUND_BLUE,
    Yellow = FOREGROUND_RED | FOREGROUND_GREEN,
    Magenta = FOREGROUND_RED | FOREGROUND_BLUE,
    White = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE,

    BrightBlue = FOREGROUND_BLUE | FOREGROUND_INTENSITY,
    BrightGreen = FOREGROUND_GREEN | FOREGROUND_INTENSITY,
    BrightRed = FOREGROUND_RED | FOREGROUND_INTENSITY,
    BrightCyan = FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY,
    BrightYellow = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY,
    BrightMagenta = FOREGROUND_RED | FOREGROUND_BLUE | FOREGROUND_INTENSITY,
    BrightWhite = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY
};

// Small helper for colored console output on Windows.
//
// Success / Info / Warning print to stdout; Error prints to stderr so
// callers can redirect/filter normal output and error output separately
// (e.g. `tool.exe > results.txt` still shows errors on screen).
class ConsoleHelper
{
public:
    static void SetColor(ConsoleColor color);
    static void ResetColor();

    static void Print(const wchar_t* format, ...);
    static void PrintColor(ConsoleColor color, const wchar_t* format, ...);

    static void Success(const wchar_t* format, ...);
    static void Error(const wchar_t* format, ...);
    static void Warning(const wchar_t* format, ...);
    static void Info(const wchar_t* format, ...);

private:
    static void VPrint(const wchar_t* format, va_list args);
    static void VPrintColor(ConsoleColor color, const wchar_t* format, va_list args);
    static void VPrintColorStream(FILE* stream, ConsoleColor color, const wchar_t* format, va_list args);

    // Cached stdout console handle. Queried once instead of on every call.
    static HANDLE GetHandle();
    static WORD GetDefaultAttributes();

    friend class ScopedConsoleColor;
};

// RAII helper: sets a color for the current scope and restores whatever
// attributes were active immediately before it, even if an exception is
// thrown. Safe to nest (each instance restores its own "before" state).
class ScopedConsoleColor
{
public:
    explicit ScopedConsoleColor(ConsoleColor color);
    ~ScopedConsoleColor();

    ScopedConsoleColor(const ScopedConsoleColor&) = delete;
    ScopedConsoleColor& operator=(const ScopedConsoleColor&) = delete;

private:
    HANDLE m_console = nullptr;
    WORD   m_oldAttributes = static_cast<WORD>(ConsoleColor::Default);
};