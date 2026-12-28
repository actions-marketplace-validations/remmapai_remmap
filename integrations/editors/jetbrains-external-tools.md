# JetBrains IDEs (IntelliJ IDEA, PyCharm, WebStorm, GoLand)

1. Open **Settings / Preferences -> Tools -> External Tools** and click **+**.
2. Configure **RemMap: Scan File**:
   - **Program:** `remmap`
   - **Arguments:** `scan "$FilePathRelativeToProjectRoot$"`
   - **Working directory:** `$ProjectFileDir$`
3. (Optional) Add **RemMap: Scan Git Diff**:
   - **Program:** `remmap`
   - **Arguments:** `scan . --diff --fail-on high`
   - **Working directory:** `$ProjectFileDir$`
4. Bind a keyboard shortcut under **Settings -> Keymap -> External Tools -> RemMap**.
