import QtQuick
import QtQuick.Layouts
import org.kde.plasma.plasmoid
import org.kde.plasma.plasma5support as Plasma5Support

PlasmoidItem {
    id: root
    readonly property color bg: "#0a0a0a"
    readonly property color line: "#2a2a2a"
    readonly property color hot: "#f4f4f4"
    readonly property color ink: "#c4c4c4"
    readonly property color dim: "#6e6e6e"
    readonly property color amber: "#c4c4c4"
    readonly property color cyan: "#8a8a8a"
    readonly property int port: Plasmoid.configuration.port || 8737
    property int newMatches: 0
    property bool alertOn: false
    property var dfState: null
    property bool online: false
    property int critical: 0
    property int high: 0
    property int untriaged: 0
    property int running: 0

    preferredRepresentation: Plasmoid.formFactor === 0 ? fullRepresentation : compactRepresentation
    switchWidth: 260
    switchHeight: 200
    toolTipMainText: "Deadfall"
    toolTipSubText: online ? critical + " critical, " + high + " high, " + untriaged + " untriaged" : "daemon offline"

    Plasma5Support.DataSource {
        id: exec
        engine: "executable"
        onNewData: source => disconnectSource(source)
    }

    function poll() {
        const xhr = new XMLHttpRequest()
        xhr.onreadystatechange = function() {
            if (xhr.readyState !== XMLHttpRequest.DONE) return
            if (xhr.status !== 200) { online = false; return }
            try {
                const state = JSON.parse(xhr.responseText)
                let c = 0, h = 0, u = 0, r = 0
                state.engagements.forEach(e => {
                    c += e.severity.critical; h += e.severity.high; u += e.untriaged
                    if (e.run && e.run.status === "running") r++
                })
                critical = c; high = h; untriaged = u; running = r
                alertOn = !!(state.discover && state.discover.alert)
                newMatches = state.discover ? (state.discover.new_matches || 0) : 0
                dfState = state
                online = true
            } catch (err) { online = false }
        }
        xhr.open("GET", "http://127.0.0.1:" + port + "/api/state")
        xhr.send()
    }

    function openTui() {
        exec.connectSource("sh -c 'kitty --title DEADFALL \"$HOME/.local/bin/deadfall\"'")
    }
    function sevColor(s) { return s === "critical" || s === "high" ? hot : s === "medium" ? amber : s === "low" ? cyan : dim }
    function stateColor(s) { return s === "ARMED" ? hot : s === "CODE" ? cyan : s === "STALE" ? amber : s === "BLOCKED" ? "#ffffff" : dim }
    function pad(s, n) { s = String(s); return s.length > n ? s.slice(0, n - 1) + "~" : s + " ".repeat(n - s.length) }

    Timer { interval: 4000; running: true; repeat: true; triggeredOnStart: true; onTriggered: root.poll() }

    component Mono: Text {
        color: root.ink
        font.family: "monospace"
        font.pixelSize: 11
        textFormat: Text.PlainText
        elide: Text.ElideRight
    }

    compactRepresentation: Rectangle {
        color: root.bg
        border.color: root.critical + root.high > 0 ? root.hot : root.line
        implicitWidth: compactText.implicitWidth + 12
        Layout.minimumWidth: implicitWidth
        Mono {
            id: compactText
            anchors.centerIn: parent
            text: !root.online ? "DF off" : "DF " + root.critical + "/" + root.high + (root.running ? " *" : "")
            color: root.critical + root.high > 0 ? root.hot : root.ink
            font.bold: true
        }
        MouseArea { anchors.fill: parent; onClicked: root.expanded = !root.expanded }
    }

    fullRepresentation: Rectangle {
        Layout.preferredWidth: 430
        Layout.preferredHeight: 360
        Layout.minimumWidth: 300
        Layout.minimumHeight: 220
        color: root.bg
        border.color: root.line

        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 7
            spacing: 3

            RowLayout {
                Mono { text: "D E A D F A L L"; color: root.hot; font.bold: true }
                Item { Layout.fillWidth: true }
                Mono {
                    text: root.online ? root.running + " running  " + root.untriaged + " untriaged"
                          + (root.alertOn ? "  " + root.newMatches + " new programs" : "") : "OFFLINE"
                    color: root.online ? root.dim : root.amber
                }
            }
            Rectangle { Layout.fillWidth: true; height: 1; color: root.line }
            Mono { text: root.pad("TARGET", 17) + root.pad("STATE", 9) + root.pad("C/H/M", 8) + root.pad("RUN", 11) + "AI"; color: root.dim }
            Repeater {
                model: root.dfState ? root.dfState.engagements.slice(0, 5) : []
                RowLayout {
                    required property var modelData
                    Layout.fillWidth: true
                    spacing: 0
                    Mono { text: root.pad(modelData.name, 17) }
                    Mono { text: root.pad(modelData.posture, 9); color: root.stateColor(modelData.posture); font.bold: modelData.posture === "ARMED" }
                    Mono { text: root.pad(modelData.severity.critical + "/" + modelData.severity.high + "/" + modelData.severity.medium, 8) }
                    Mono {
                        text: root.pad(!modelData.run ? "-" : modelData.run.status === "running" ? modelData.run.stage : modelData.run.status, 11)
                        color: modelData.run && modelData.run.status === "running" ? root.hot : root.dim
                    }
                    Mono { Layout.fillWidth: true; text: modelData.ai ? modelData.ai.status : "-"; color: root.dim }
                }
            }
            Rectangle { Layout.fillWidth: true; height: 1; color: root.line }
            Mono { text: "TOP FINDINGS"; color: root.hot }
            Repeater {
                model: root.dfState ? root.dfState.findings.filter(f => f.status !== "fp" && f.status !== "dupe").slice(0, 4) : []
                RowLayout {
                    required property var modelData
                    Layout.fillWidth: true
                    spacing: 0
                    Mono { text: root.pad(modelData.severity.toUpperCase(), 9); color: root.sevColor(modelData.severity); font.bold: true }
                    Mono { Layout.fillWidth: true; text: modelData.title }
                }
            }
            Rectangle { Layout.fillWidth: true; height: 1; color: root.line }
            Mono { text: "DELTAS"; color: root.hot }
            ListView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                interactive: true
                model: root.dfState ? root.dfState.events.filter(e => e.level !== "info").slice(0, 25) : []
                delegate: Mono {
                    required property var modelData
                    width: ListView.view.width
                    text: "> " + modelData.msg
                    color: modelData.level === "error" ? root.hot : modelData.level === "delta" ? root.ink : root.dim
                    font.bold: modelData.level === "error"
                }
            }
            Mono {
                Layout.alignment: Qt.AlignRight
                text: "[ open TUI ]"
                color: tuiMouse.containsMouse ? root.hot : root.dim
                MouseArea { id: tuiMouse; anchors.fill: parent; hoverEnabled: true; onClicked: root.openTui() }
            }
        }
    }
}
