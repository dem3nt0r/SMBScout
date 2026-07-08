#include "ConsoleHelper.h"

HANDLE ConsoleHelper::GetHandle() {
    // GetStdHandle just returns a cached process-wide value internally,
    // but a static local avoids the call (and the STD_OUTPUT_HANDLE
    // lookup) on every single print.
    static HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    return hConsole;
}

WORD ConsoleHelper::GetDefaultAttributes() {

    CONSOLE_SCREEN_BUFFER_INFO info{};

    if (GetConsoleScreenBufferInfo(GetHandle(), &info)) {
        return info.wAttributes;
    }

    return static_cast<WORD>(ConsoleColor::Default);
}

void ConsoleHelper::SetColor(ConsoleColor color) {
    SetConsoleTextAttribute(GetHandle(), static_cast<WORD>(color));
}

void ConsoleHelper::ResetColor() {
    SetConsoleTextAttribute(GetHandle(), GetDefaultAttributes());
}

void ConsoleHelper::VPrint(const wchar_t* format, va_list args) {
    vwprintf(format, args);
}

// ConsoleHelper::Print(L"Alastor Moody %lu\n", GetCurrentProcessId());
void ConsoleHelper::Print(const wchar_t* format, ...) {

    va_list args;
    va_start(args, format);

    VPrint(format, args);

    va_end(args);
}

// ConsoleHelper::VPrintColor(ConsoleColor::BrightMagenta, L"Hello - %ls\n", L"Alastor Moody");
void ConsoleHelper::VPrintColor(ConsoleColor color, const wchar_t* format, va_list args)
{
    ScopedConsoleColor scope(color);
    vwprintf(format, args);
}

// Same as VPrintColor, but writes to an arbitrary stream (used for stderr).
void ConsoleHelper::VPrintColorStream(FILE* stream, ConsoleColor color, const wchar_t* format, va_list args)
{
    ScopedConsoleColor scope(color);
    vfwprintf(stream, format, args);
}

// ConsoleHelper::PrintColor(ConsoleColor::BrightMagenta, L"Hello - %ls\n", L"Alastor Moody");
void ConsoleHelper::PrintColor(ConsoleColor color, const wchar_t* format, ...) {

    va_list args;
    va_start(args, format);

    VPrintColor(color, format, args);

    va_end(args);
}

//ConsoleHelper::Success(L"Hello Alastor Moody\n");
void ConsoleHelper::Success(const wchar_t* format, ...) {

    va_list args;
    va_start(args, format);

    VPrintColor(ConsoleColor::BrightGreen, format, args);

    va_end(args);
}

//ConsoleHelper::Error(L"Hello Alastor Moody\n");
void ConsoleHelper::Error(const wchar_t* format, ...) {

    va_list args;
    va_start(args, format);

    VPrintColorStream(stderr, ConsoleColor::BrightRed, format, args);

    va_end(args);
}

//ConsoleHelper::Warning(L"Hello Alastor Moody\n");
void ConsoleHelper::Warning(const wchar_t* format, ...) {

    va_list args;
    va_start(args, format);

    VPrintColor(ConsoleColor::BrightYellow, format, args);

    va_end(args);
}

//ConsoleHelper::Info(L"Hello Alastor Moody\n");
void ConsoleHelper::Info(const wchar_t* format, ...) {

    va_list args;
    va_start(args, format);

    VPrintColor(ConsoleColor::BrightCyan, format, args);

    va_end(args);
}

ScopedConsoleColor::ScopedConsoleColor(ConsoleColor color) {

    m_console = ConsoleHelper::GetHandle();
    m_oldAttributes = ConsoleHelper::GetDefaultAttributes();

    SetConsoleTextAttribute(m_console, static_cast<WORD>(color));
}

ScopedConsoleColor::~ScopedConsoleColor()
{
    SetConsoleTextAttribute(m_console, m_oldAttributes);
}