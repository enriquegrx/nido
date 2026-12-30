; Nido keeps its data (wallets, filters, settings) in %LOCALAPPDATA%\NIDO ++, not in the
; %LOCALAPPDATA%\<identifier> folder Tauri clears: when the user ticks "delete app data"
; on uninstall, clear that one too. Never on an update.
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    SetShellVarContext current
    RmDir /r "$LOCALAPPDATA\NIDO ++"
  ${EndIf}
!macroend
