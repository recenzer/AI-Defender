Unicode true
RequestExecutionLevel user
SetCompressor /SOLID lzma
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

Name "AI-Defender"
OutFile "${OUTPUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\AI-Defender"
InstallDirRegKey HKCU "Software\recenzer\AI-Defender" "InstallDir"
VIProductVersion "${PRODUCT_VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "AI-Defender"
VIAddVersionKey /LANG=1033 "FileDescription" "AI-Defender Setup"
VIAddVersionKey /LANG=1033 "FileVersion" "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "AI-Defender contributors"
!define MUI_ICON "${SETUP_ICON}"
!define MUI_UNICON "${SETUP_ICON}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\AI-Defender.exe"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"

LangString AppComponent ${LANG_ENGLISH} "AI-Defender application"
LangString AppComponent ${LANG_RUSSIAN} "Приложение AI-Defender"
LangString PathComponent ${LANG_ENGLISH} "Add aidefender-cli to PATH (current user)"
LangString PathComponent ${LANG_RUSSIAN} "Добавить aidefender-cli в PATH текущего пользователя"
LangString PathFailed ${LANG_ENGLISH} "AI-Defender was installed, but PATH could not be updated. Run aidefender-cli.exe from the installation directory."
LangString PathFailed ${LANG_RUSSIAN} "AI-Defender установлен, но изменить PATH не удалось. Запускай aidefender-cli.exe из папки установки."

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "This installer requires Windows x64."
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext current
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext current
FunctionEnd

Section "$(AppComponent)"
  SectionIn RO
  SetOutPath "$INSTDIR"
  File /r "${PAYLOAD}\*.*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortCut "$SMPROGRAMS\AI-Defender.lnk" "$INSTDIR\AI-Defender.exe"
  WriteRegStr HKCU "Software\recenzer\AI-Defender" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Defender" "DisplayName" "AI-Defender"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Defender" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Defender" "Publisher" "AI-Defender contributors"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Defender" "DisplayIcon" "$INSTDIR\AI-Defender.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Defender" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Defender" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Defender" "NoRepair" 1
  ReadRegStr $0 HKCU "Software\recenzer\AI-Defender" "CLIPath"
  ${If} $0 != ""
    nsExec::Exec '"$INSTDIR\aidefender-cli.exe" --refresh-cli-path'
    Pop $0
    ${If} $0 != "0"
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(PathFailed)" /SD IDOK
    ${EndIf}
  ${EndIf}
SectionEnd

Section /o "$(PathComponent)"
  nsExec::Exec '"$INSTDIR\aidefender-cli.exe" --enable-cli-path'
  Pop $0
  ${If} $0 != "0"
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(PathFailed)" /SD IDOK
  ${EndIf}
SectionEnd

Section "Uninstall"
  ${If} ${FileExists} "$INSTDIR\aidefender-cli.exe"
    nsExec::Exec '"$INSTDIR\aidefender-cli.exe" --remove-cli-path'
    Pop $0
  ${EndIf}
  ReadRegStr $0 HKCU "Software\recenzer\AI-Defender" "InstallDir"
  ${If} $0 == $INSTDIR
    Delete "$SMPROGRAMS\AI-Defender.lnk"
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Defender"
    DeleteRegValue HKCU "Software\recenzer\AI-Defender" "InstallDir"
    DeleteRegKey /ifempty HKCU "Software\recenzer\AI-Defender"
  ${EndIf}
  Delete "$INSTDIR\AI-Defender.exe"
  Delete "$INSTDIR\aidefender-cli.exe"
  Delete "$INSTDIR\START-HERE.txt"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\NOTICE"
  Delete "$INSTDIR\LICENSE-Python.txt"
  Delete "$INSTDIR\LICENSE-Tk.txt"
  Delete "$INSTDIR\tools\site\node.exe"
  Delete "$INSTDIR\tools\site\LICENSE-Node.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\_internal"
  RMDir "$INSTDIR\tools\site"
  RMDir "$INSTDIR\tools"
  RMDir "$INSTDIR"
SectionEnd
