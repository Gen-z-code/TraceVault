; TraceVault NSIS installer hooks (used by bundle.windows.nsis.installerHooks).
;
; The Tauri NSIS installer records its install folder as the default value of
; HKCU\Software\tracevault\TraceVault and leaves it behind on uninstall. The MSI
; reads that key in AppSearch, so after an NSIS install + uninstall a later MSI
; install went into the old per-user folder instead of Program Files.
; Remove only the NSIS value; the MSI keeps its own "InstallDir" value there.
!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegValue HKCU "Software\tracevault\TraceVault" ""
  DeleteRegKey /ifempty HKCU "Software\tracevault\TraceVault"
  DeleteRegKey /ifempty HKCU "Software\tracevault"
!macroend
