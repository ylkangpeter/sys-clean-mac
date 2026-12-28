# Localization

The app supports English (`en.lproj`) and Simplified Chinese (`zh-Hans.lproj`). Each .strings table in both directories has the same stable keys and format specifiers. `SCL(key)` selects the explicit app preference or the system’s preferred supported language, then falls back to English. Additional languages can add matching .lproj catalogs and an explicit supported language mapping/choice.

- Translate catalog values, not keys, rule IDs, path components, category/page IDs, error/reason codes, history outcome codes, or protection identifiers.
- Do not use a localized string in safety predicates or for dispatch. Use stable constants from SCLocalization.h and the internal incomplete-diagnostic marker; display the translated marker only at presentation.
- Keep every format specifier in the correct order and integer/object type. Use localized format helpers for byte counts and dates.
- Newly recorded timestamps are ISO-8601; LegacyHistory.plist maps recognized old stored Chinese labels without guessing old unparseable timestamps.
- App language may be switched in the menu or settings when idle. Existing translated observations are cleared rather than mixed with new-language diagnostics; no scan runs automatically.
- Run `python3 Scripts/check-localizations.py` before commit. It checks production literal migration, key parity, missing references, duplicate keys, and matching format placeholders, then run the native synthetic tests.

Apple-provided file pickers and system settings use the operating system’s own language; SysClean’s own titles, prompts, menu items, and messages use the selected app language.

All catalogs are local resources, no network or translation service runs on the target machine.

The cleanup window uses SCBilingual pairs alongside the resource catalogs. The audit compares placeholders in both formats. LegacyLiterals.txt lists existing Chinese identifiers and untranslated strings by source file. Remove entries as they migrate. Do not add new untranslated labels to this list.
