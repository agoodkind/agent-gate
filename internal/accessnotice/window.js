ObjC.import("AppKit")

function run(argv) {
    const names = argv.map(path => ObjC.unwrap($(path).lastPathComponent))
    const app = $.NSApplication.sharedApplication
    app.setActivationPolicy($.NSApplicationActivationPolicyAccessory)
    const alert = $.NSAlert.alloc.init
    alert.messageText = "Check Full Disk Access for Agent Gate"
    alert.informativeText = "Agent Gate could not read a protected file. Check " + names.join(" and ") + " in System Settings.\n\nIf access is already on, click Check Again.\n\nTo add a missing entry, copy its path, click + and press Command-Shift-G. Paste the path, press Return and click Open."
    alert.addButtonWithTitle("Check Again")
    alert.addButtonWithTitle("Not Now")
    const view = $.NSView.alloc.initWithFrame($.NSMakeRect(0,0,340,72 + names.length * 30))
    const status = $.NSTextField.labelWithString("")
    status.frame = $.NSMakeRect(0,0,330,30)
    status.maximumNumberOfLines = 2
    view.addSubview(status)
    ObjC.registerSubclass({
        name: "AccessActions",
        methods: {
            "copyPath:": {types:["void",["id"]],implementation:function(sender) {
                const program = $(argv[sender.tag])
                const board = $.NSPasteboard.generalPasteboard
                board.clearContents
                status.stringValue = board.setStringForType(program,$.NSPasteboardTypeString) ? "Copied " + names[sender.tag] : "Could not copy the path."
            }},
            "settings:": {types:["void",["id"]],implementation:function(sender) {
                const url = $.NSURL.URLWithString("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
                if (!$.NSWorkspace.sharedWorkspace.openURL(url)) status.stringValue = "Could not open System Settings."
            }}
        }
    })
    const actions = $.AccessActions.alloc.init
    function button(title,selector,x,width,y,tag) {
        const control = $.NSButton.buttonWithTitleTargetAction(title,actions,selector)
        control.tag = tag
        control.frame = $.NSMakeRect(x,y,width,32)
        view.addSubview(control)
    }
    names.forEach((name,index) => button("Copy Path for " + name,"copyPath:",0,340,66 + (names.length-index-1)*30,index))
    button("Open System Settings","settings:",0,340,32,0)
    alert.accessoryView = view
    app.activateIgnoringOtherApps(true)
    while (alert.runModal === 1000) {
        $.NSFileHandle.fileHandleWithStandardOutput.writeData($("check\n").dataUsingEncoding($.NSUTF8StringEncoding))
        const data = $.NSFileHandle.fileHandleWithStandardInput.availableData
        if (!data.length) return
        const result = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data,$.NSUTF8StringEncoding))
        if (result === "ok") return
        status.stringValue = result
    }
}
