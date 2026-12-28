on run arguments
	set programName to item 1 of arguments
	set blockedPath to item 2 of arguments
	set settingsPage to "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"

	set explanation to "macOS is not letting Agent Gate open this file:" & return & blockedPath & return & return & "Agent Gate cannot fully check commands in this folder." & return & return & "To fix this, open System Settings and turn on " & programName & " under Full Disk Access. If it is not in the list, click + and choose it from the folder that opens."

	set answer to display dialog explanation with title "Agent Gate needs Full Disk Access" buttons {"Not Now", "Open System Settings"} default button "Open System Settings" cancel button "Not Now" with icon caution

	if button returned of answer is "Open System Settings" then
		tell me to open location settingsPage
		do shell script "/usr/bin/open -R " & quoted form of (item 3 of arguments)
	end if
end run
