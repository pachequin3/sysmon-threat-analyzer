const { useState, useEffect, useMemo, useCallback } = React;
const { LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } = window.Recharts;

// --- Types ---
// Defined dynamically via parsers later

// --- Global Context / State (Simulating Zustand) ---
const StateContext = React.createContext();

const initialState = {
  rawEvents: [],
  parsedEvents: [],
  alerts: [],
  metadata: null,
  isProcessing: false,
  progress: 0,
};

function reducer(state, action) {
  switch (action.type) {
    case 'SET_PROCESSING': return { ...state, isProcessing: action.payload };
    case 'SET_PROGRESS': return { ...state, progress: action.payload };
    case 'LOAD_DATA': return { 
        ...state, 
        rawEvents: action.payload.rawEvents,
        parsedEvents: action.payload.parsedEvents,
        metadata: action.payload.metadata
    };
    case 'SET_ALERTS': return { ...state, alerts: action.payload };
    case 'RESET': return initialState;
    default: return state;
  }
}

// --- Icons (SVG) ---
const Icons = {
  Shield: () => <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="text-soc-text"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>,
  Upload: () => <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg>,
  Activity: () => <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>,
  AlertTriangle: () => <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12" y1="9" y2="13"/><line x1="12" x2="12.01" y1="17" y2="17"/></svg>,
};

// --- Detection Engine (Strategy Pattern) ---
const RULES = [
  {
    id: "R001",
    name: "EncodedCommand PowerShell",
    severity: "High",
    tactic: "Execution",
    technique: "Command and Scripting Interpreter: PowerShell",
    mitreId: "T1059.001",
    description: "Detects usage of Base64 encoded commands in PowerShell.",
    evaluate: (event) => {
      if (event.System_EventID !== 1) return null;
      const cmd = (event.EventData_CommandLine || "").toLowerCase();
      if (cmd.includes("-enc") || cmd.includes("-encodedcommand") || cmd.includes("-ec")) {
        return { match: true, evidence: cmd };
      }
      return null;
    }
  },
  {
    id: "R002",
    name: "Hidden PowerShell Window",
    severity: "Medium",
    tactic: "Defense Evasion",
    technique: "Hidden Window",
    mitreId: "T1564.003",
    description: "Detects PowerShell executed with a hidden window style.",
    evaluate: (event) => {
      if (event.System_EventID !== 1) return null;
      const cmd = (event.EventData_CommandLine || "").toLowerCase();
      if (cmd.includes("-w hidden") || cmd.includes("-windowstyle hidden")) {
        return { match: true, evidence: cmd };
      }
      return null;
    }
  },
  {
    id: "R003",
    name: "Invoke-Expression (IEX)",
    severity: "High",
    tactic: "Execution",
    technique: "Command and Scripting Interpreter: PowerShell",
    mitreId: "T1059.001",
    description: "Detects execution of IEX which is often used to download and execute payloads in memory.",
    evaluate: (event) => {
      if (event.System_EventID !== 1) return null;
      const cmd = (event.EventData_CommandLine || "").toLowerCase();
      if (cmd.includes("iex ") || cmd.includes("invoke-expression")) {
        return { match: true, evidence: cmd };
      }
      return null;
    }
  },
  {
    id: "R004",
    name: "Execution from Suspicious Directory",
    severity: "Medium",
    tactic: "Defense Evasion",
    technique: "Masquerading",
    mitreId: "T1036",
    description: "Detects processes executing from Temp, AppData, or Public directories.",
    evaluate: (event) => {
      if (event.System_EventID !== 1) return null;
      const dir = (event.EventData_CurrentDirectory || "").toLowerCase();
      const img = (event.EventData_Image || "").toLowerCase();
      if (dir.includes("\\temp\\") || dir.includes("\\appdata\\") || dir.includes("\\public\\") ||
          img.includes("\\temp\\") || img.includes("\\appdata\\") || img.includes("\\public\\")) {
        return { match: true, evidence: `Dir: ${dir} | Image: ${img}` };
      }
      return null;
    }
  },
  {
    id: "R005",
    name: "Incoming Public RDP Connection",
    severity: "Critical",
    tactic: "Initial Access",
    technique: "External Remote Services",
    mitreId: "T1133",
    description: "Detects incoming RDP connections from non-RFC1918 (Public) IPs.",
    evaluate: (event) => {
      if (event.System_EventID !== 3) return null;
      if (event.EventData_DestinationPort === "3389" && event.EventData_Initiated === "false") {
         const sip = event.EventData_SourceIp || "";
         if (!sip.startsWith("10.") && !sip.startsWith("192.168.") && !sip.match(/^172\.(1[6-9]|2[0-9]|3[0-1])\./)) {
             return { match: true, evidence: `Source IP: ${sip} -> Port 3389` };
         }
      }
      return null;
    }
  },
  {
    id: "R006",
    name: "Outgoing Public RDP Connection",
    severity: "High",
    tactic: "Lateral Movement",
    technique: "Remote Services: Remote Desktop Protocol",
    mitreId: "T1021.001",
    description: "Detects outgoing RDP connections to non-RFC1918 IPs.",
    evaluate: (event) => {
      if (event.System_EventID !== 3) return null;
      if (event.EventData_DestinationPort === "3389" && event.EventData_Initiated === "true") {
         const dip = event.EventData_DestinationIp || "";
         if (!dip.startsWith("10.") && !dip.startsWith("192.168.") && !dip.match(/^172\.(1[6-9]|2[0-9]|3[0-1])\./)) {
             return { match: true, evidence: `Dest IP: ${dip} via mstsc.exe` };
         }
      }
      return null;
    }
  },
  {
    id: "R007",
    name: "Registry Run/RunOnce Persistence",
    severity: "High",
    tactic: "Persistence",
    technique: "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    mitreId: "T1547.001",
    description: "Detects modifications to Windows Run/RunOnce registry keys.",
    evaluate: (event) => {
      if (event.System_EventID !== 12 && event.System_EventID !== 13) return null;
      const target = (event.EventData_TargetObject || "").toLowerCase();
      if (target.includes("currentversion\\run") || target.includes("currentversion\\runonce")) {
        return { match: true, evidence: target };
      }
      return null;
    }
  },
  {
    id: "R008",
    name: "Windows Service Modification",
    severity: "High",
    tactic: "Persistence",
    technique: "Create or Modify System Process: Windows Service",
    mitreId: "T1543.003",
    description: "Detects modifications to Windows Services in the registry.",
    evaluate: (event) => {
      if (event.System_EventID !== 12 && event.System_EventID !== 13) return null;
      const target = (event.EventData_TargetObject || "").toLowerCase();
      if (target.includes("system\\currentcontrolset\\services\\")) {
        return { match: true, evidence: target };
      }
      return null;
    }
  },
  {
    id: "R009",
    name: "IFEO Modification",
    severity: "Critical",
    tactic: "Privilege Escalation",
    technique: "Event Triggered Execution: Image File Execution Options Injection",
    mitreId: "T1546.012",
    description: "Detects modifications to Image File Execution Options for persistence or evasion.",
    evaluate: (event) => {
      if (event.System_EventID !== 12 && event.System_EventID !== 13) return null;
      const target = (event.EventData_TargetObject || "").toLowerCase();
      if (target.includes("image file execution options")) {
        return { match: true, evidence: target };
      }
      return null;
    }
  },
  {
    id: "R011",
    name: "PowerShell ExecutionPolicy Bypass",
    severity: "Medium",
    tactic: "Defense Evasion",
    technique: "Execution Guardrails: Bypass",
    mitreId: "T1480",
    description: "Detects attempts to bypass PowerShell execution policies.",
    evaluate: (event) => {
      if (event.System_EventID !== 1) return null;
      const cmd = (event.EventData_CommandLine || "").toLowerCase();
      if (cmd.includes("-ep bypass") || cmd.includes("-executionpolicy bypass")) {
        return { match: true, evidence: cmd };
      }
      return null;
    }
  },
  {
    id: "R012",
    name: "Suspicious Rundll32 Execution",
    severity: "High",
    tactic: "Defense Evasion",
    technique: "System Binary Proxy Execution: Rundll32",
    mitreId: "T1218.011",
    description: "Detects suspicious usage of rundll32.exe (e.g., executing payload from Temp/Public).",
    evaluate: (event) => {
      if (event.System_EventID !== 1) return null;
      const cmd = (event.EventData_CommandLine || "").toLowerCase();
      if (cmd.includes("rundll32.exe") && (cmd.includes("\\public\\") || cmd.includes("\\temp\\") || cmd.includes("appdata"))) {
        return { match: true, evidence: cmd };
      }
      return null;
    }
  },
  {
    id: "R013",
    name: "Suspicious Regsvr32 Execution",
    severity: "High",
    tactic: "Defense Evasion",
    technique: "System Binary Proxy Execution: Regsvr32",
    mitreId: "T1218.010",
    description: "Detects suspicious regsvr32.exe executions, such as scrobj.dll bypass.",
    evaluate: (event) => {
      if (event.System_EventID !== 1) return null;
      const cmd = (event.EventData_CommandLine || "").toLowerCase();
      if (cmd.includes("regsvr32") && (cmd.includes("/i:") || cmd.includes("scrobj.dll"))) {
        return { match: true, evidence: cmd };
      }
      return null;
    }
  }
];

// Heuristic Rule 10: PowerShell Burst
function evaluateBurst(events) {
    const alerts = [];
    const psEvents = events.filter(e => e.System_EventID === 1 && (e.EventData_Image || "").toLowerCase().includes("powershell.exe"));
    
    // Group by minute
    const timeMap = {};
    psEvents.forEach(e => {
        const d = new Date(e.System_TimeCreated);
        const key = `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}-${d.getHours()}-${d.getMinutes()}`;
        if (!timeMap[key]) timeMap[key] = [];
        timeMap[key].push(e);
    });

    for (const [key, evts] of Object.entries(timeMap)) {
        if (evts.length >= 5) {
            alerts.push({
                id: `BURST-${Date.now()}-${Math.random()}`,
                ruleId: "R010",
                ruleName: "PowerShell Burst (<60s)",
                severity: "High",
                tactic: "Execution",
                technique: "Command and Scripting Interpreter: PowerShell",
                mitreId: "T1059.001",
                description: `Detected ${evts.length} PowerShell processes started within the same minute.`,
                evidence: `Count: ${evts.length} at ${evts[0].System_TimeCreated}`,
                event: evts[0], // attach first event as rep
                timestamp: evts[0].System_TimeCreated
            });
        }
    }
    return alerts;
}

// Light Correlator
function correlateAlerts(alerts) {
    // If an event triggers both EncodedCommand and HiddenWindow, upgrade to Critical
    const correlated = [...alerts];
    const eventAlertMap = {};
    
    alerts.forEach(a => {
        const eid = a.event.System_TimeCreated + a.event.System_EventID;
        if (!eventAlertMap[eid]) eventAlertMap[eid] = [];
        eventAlertMap[eid].push(a);
    });

    for (const [eid, evtAlerts] of Object.entries(eventAlertMap)) {
        if (evtAlerts.length > 1) {
             const ruleIds = evtAlerts.map(a => a.ruleId);
             if (ruleIds.includes("R001") && ruleIds.includes("R002")) {
                 // Create correlated alert
                 correlated.push({
                    id: `CORR-${Date.now()}-${Math.random()}`,
                    ruleId: "C001",
                    ruleName: "CORRELATION: Hidden Encoded PowerShell",
                    severity: "Critical",
                    tactic: "Execution & Evasion",
                    technique: "Multiple",
                    mitreId: "T1059.001, T1564.003",
                    description: "Event triggered multiple defense evasion and execution rules simultaneously.",
                    evidence: `Rules triggered: ${ruleIds.join(', ')}`,
                    event: evtAlerts[0].event,
                    timestamp: evtAlerts[0].timestamp
                 });
             }
        }
    }
    return correlated;
}

// --- Components ---

function FileUploader() {
  const { state, dispatch } = React.useContext(StateContext);
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState(null);

  const processFile = async (file) => {
    dispatch({ type: 'SET_PROCESSING', payload: true });
    dispatch({ type: 'SET_PROGRESS', payload: 10 });
    setError(null);

    const reader = new FileReader();
    reader.onload = async (e) => {
      try {
        dispatch({ type: 'SET_PROGRESS', payload: 40 });
        const text = e.target.result;
        
        // Simulating worker delay to allow UI render for large files
        setTimeout(() => {
            try {
                const data = JSON.parse(text);
                dispatch({ type: 'SET_PROGRESS', payload: 60 });
                
                const rawEvents = data.Events || [];
                const metadata = {
                    hostname: data.Hostname,
                    extractionDate: data.ExtractionDate,
                    totalEvents: data.TotalEvents
                };

                // Detection Engine Run
                let alerts = [];
                rawEvents.forEach((event, idx) => {
                    RULES.forEach(rule => {
                        const result = rule.evaluate(event);
                        if (result && result.match) {
                            alerts.push({
                                id: `ALRT-${idx}-${rule.id}`,
                                ruleId: rule.id,
                                ruleName: rule.name,
                                severity: rule.severity,
                                tactic: rule.tactic,
                                technique: rule.technique,
                                mitreId: rule.mitreId,
                                description: rule.description,
                                evidence: result.evidence,
                                event: event,
                                timestamp: event.System_TimeCreated || event.EventData_UtcTime
                            });
                        }
                    });
                });

                dispatch({ type: 'SET_PROGRESS', payload: 80 });

                // Burst & Correlation
                const burstAlerts = evaluateBurst(rawEvents);
                alerts = alerts.concat(burstAlerts);
                alerts = correlateAlerts(alerts);

                // Sort by time
                alerts.sort((a,b) => new Date(b.timestamp) - new Date(a.timestamp));

                dispatch({ type: 'SET_PROGRESS', payload: 100 });
                
                dispatch({ 
                    type: 'LOAD_DATA', 
                    payload: { rawEvents, parsedEvents: rawEvents, metadata } 
                });
                dispatch({ type: 'SET_ALERTS', payload: alerts });
                dispatch({ type: 'SET_PROCESSING', payload: false });
            } catch (err) {
                console.error(err);
                setError("Failed to parse JSON. Please ensure it is a valid Sysmon export.");
                dispatch({ type: 'SET_PROCESSING', payload: false });
            }
        }, 100);
        
      } catch (err) {
        setError("Error reading file.");
        dispatch({ type: 'SET_PROCESSING', payload: false });
      }
    };
    reader.readAsText(file);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      processFile(e.dataTransfer.files[0]);
    }
  };

  return (
    <div className="flex flex-col items-center justify-center min-h-[80vh]">
      <div className="mb-8 text-center">
        <h1 className="text-4xl font-bold text-white mb-4 tracking-tight flex items-center justify-center gap-3">
          <Icons.Shield /> Sysmon Threat Analyzer
        </h1>
        <p className="text-soc-muted max-w-lg">
          Upload a JSON file containing exported Sysmon events to begin analysis. Processing is done 100% locally in your browser.
        </p>
      </div>

      <div 
        className={`glass-panel w-full max-w-2xl p-12 rounded-2xl border-2 border-dashed transition-all ${dragActive ? 'border-brand-500 bg-brand-900/20' : 'border-soc-border hover:border-brand-500/50'}`}
        onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
        onDragLeave={() => setDragActive(false)}
        onDrop={handleDrop}
      >
        <div className="flex flex-col items-center justify-center text-center">
          <div className="w-16 h-16 rounded-full bg-brand-900/50 flex items-center justify-center mb-6 text-brand-500">
             <Icons.Upload />
          </div>
          <p className="text-xl font-semibold mb-2">Drag and drop your Sysmon JSON file here</p>
          <p className="text-soc-muted mb-6">or</p>
          <label className="bg-brand-600 hover:bg-brand-500 text-white px-6 py-3 rounded-lg font-medium cursor-pointer transition-colors shadow-lg shadow-brand-500/20">
            Browse Files
            <input type="file" className="hidden" accept=".json" onChange={(e) => processFile(e.target.files[0])} />
          </label>
        </div>

        {state.isProcessing && (
          <div className="mt-8">
            <div className="flex justify-between text-sm mb-2 text-brand-500 font-medium">
              <span>Processing data client-side...</span>
              <span>{state.progress}%</span>
            </div>
            <div className="w-full bg-soc-bg rounded-full h-2 overflow-hidden">
              <div className="bg-brand-500 h-2 rounded-full transition-all duration-300" style={{ width: `${state.progress}%` }}></div>
            </div>
          </div>
        )}

        {error && (
            <div className="mt-6 p-4 bg-red-900/30 border border-red-500/50 text-red-200 rounded-lg text-sm">
                {error}
            </div>
        )}
      </div>
    </div>
  );
}

function StatCard({ title, value, subtitle, colorClass }) {
    return (
        <div className="glass-panel p-6 rounded-xl flex flex-col relative overflow-hidden">
            <div className={`absolute top-0 right-0 w-24 h-24 bg-gradient-to-br ${colorClass} opacity-10 rounded-full -mr-4 -mt-4 blur-2xl`}></div>
            <span className="text-soc-muted text-sm font-medium mb-1 uppercase tracking-wider">{title}</span>
            <span className="text-3xl font-bold text-white mb-1">{value}</span>
            {subtitle && <span className="text-xs text-soc-muted">{subtitle}</span>}
        </div>
    );
}

function Dashboard() {
    const { state } = React.useContext(StateContext);
    
    // Stats calc
    const totalEvents = state.rawEvents.length;
    const totalAlerts = state.alerts.length;
    const criticalAlerts = state.alerts.filter(a => a.severity === 'Critical').length;
    
    // Calculate Risk Score (0-100)
    let score = 100;
    score -= (criticalAlerts * 15);
    score -= (state.alerts.filter(a => a.severity === 'High').length * 5);
    score -= (state.alerts.filter(a => a.severity === 'Medium').length * 2);
    score = Math.max(0, score);
    
    let riskColor = "from-green-500 to-green-600";
    if (score < 80) riskColor = "from-yellow-500 to-yellow-600";
    if (score < 50) riskColor = "from-red-500 to-red-600";

    // Chart Data: Severity
    const sevMap = { Critical:0, High:0, Medium:0, Low:0 };
    state.alerts.forEach(a => { if(sevMap[a.severity]!==undefined) sevMap[a.severity]++; });
    const sevData = [
        { name: 'Critical', value: sevMap.Critical, color: '#ef4444' },
        { name: 'High', value: sevMap.High, color: '#f97316' },
        { name: 'Medium', value: sevMap.Medium, color: '#eab308' },
    ].filter(d => d.value > 0);

    // Chart Data: Mitre Top Tactics
    const tacticMap = {};
    state.alerts.forEach(a => {
        tacticMap[a.tactic] = (tacticMap[a.tactic] || 0) + 1;
    });
    const tacticData = Object.entries(tacticMap).map(([name, value]) => ({name, value})).sort((a,b)=>b.value-a.value).slice(0,5);

    // Top Users
    const userMap = {};
    state.rawEvents.forEach(e => {
        const u = e.EventData_User;
        if(u && u !== "NT AUTHORITY\\SYSTEM") {
            userMap[u] = (userMap[u] || 0) + 1;
        }
    });
    const topUsers = Object.entries(userMap).map(([name, count]) => ({name, count})).sort((a,b)=>b.count-a.count).slice(0,5);

    return (
        <div className="p-8 max-w-[1600px] mx-auto animate-in fade-in duration-500">
            <header className="flex justify-between items-end mb-8 border-b border-soc-border pb-6">
                <div>
                    <h1 className="text-3xl font-bold text-white mb-2 flex items-center gap-3">
                        <Icons.Activity /> SOC Dashboard
                    </h1>
                    <p className="text-soc-muted">Analysis complete. Processing {totalEvents} events.</p>
                </div>
                <div className="flex items-center gap-4">
                    <div className="text-right">
                        <div className="text-sm text-soc-muted uppercase tracking-wider mb-1">Overall Security Score</div>
                        <div className={`text-3xl font-bold bg-clip-text text-transparent bg-gradient-to-r ${riskColor}`}>
                            {score}/100
                        </div>
                    </div>
                </div>
            </header>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
                <StatCard title="Total Events" value={totalEvents} colorClass="from-blue-500 to-blue-600" />
                <StatCard title="Total Alerts" value={totalAlerts} colorClass="from-orange-500 to-orange-600" />
                <StatCard title="Critical Threats" value={criticalAlerts} colorClass="from-red-500 to-red-600" />
                <StatCard title="Extraction Host" value={state.metadata?.hostname || "Unknown"} colorClass="from-slate-500 to-slate-600" />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-8">
                {/* Severity Chart */}
                <div className="glass-panel p-6 rounded-xl">
                    <h3 className="text-lg font-semibold mb-6">Alert Severity Distribution</h3>
                    <div className="h-64">
                        <ResponsiveContainer width="100%" height="100%">
                            <PieChart>
                                <Pie data={sevData} cx="50%" cy="50%" innerRadius={60} outerRadius={80} paddingAngle={5} dataKey="value">
                                    {sevData.map((entry, index) => (
                                        <Cell key={`cell-${index}`} fill={entry.color} />
                                    ))}
                                </Pie>
                                <Tooltip contentStyle={{backgroundColor: '#1e293b', border: 'none', borderRadius: '8px'}} />
                                <Legend />
                            </PieChart>
                        </ResponsiveContainer>
                    </div>
                </div>

                {/* MITRE Top Tactics */}
                <div className="glass-panel p-6 rounded-xl">
                    <h3 className="text-lg font-semibold mb-6">Top MITRE ATT&CK Tactics</h3>
                    <div className="h-64">
                        <ResponsiveContainer width="100%" height="100%">
                            <BarChart data={tacticData} layout="vertical" margin={{ top: 5, right: 30, left: 20, bottom: 5 }}>
                                <CartesianGrid strokeDasharray="3 3" stroke="#334155" horizontal={false} />
                                <XAxis type="number" stroke="#94a3b8" />
                                <YAxis dataKey="name" type="category" width={100} stroke="#94a3b8" tick={{fontSize: 12}} />
                                <Tooltip contentStyle={{backgroundColor: '#1e293b', border: 'none', borderRadius: '8px'}} />
                                <Bar dataKey="value" fill="#0ea5e9" radius={[0, 4, 4, 0]} />
                            </BarChart>
                        </ResponsiveContainer>
                    </div>
                </div>
            </div>

            {/* Alert Table Placeholder for full SPA integration */}
            <div className="glass-panel p-6 rounded-xl">
                <div className="flex justify-between items-center mb-6">
                    <h3 className="text-lg font-semibold">Recent High Confidence Alerts</h3>
                    <button className="text-sm text-brand-500 hover:text-brand-400">View All Events →</button>
                </div>
                <div className="overflow-x-auto">
                    <table className="w-full text-left text-sm">
                        <thead className="bg-soc-bg/50 border-b border-soc-border">
                            <tr>
                                <th className="p-4 font-medium text-soc-muted">Time</th>
                                <th className="p-4 font-medium text-soc-muted">Severity</th>
                                <th className="p-4 font-medium text-soc-muted">Rule</th>
                                <th className="p-4 font-medium text-soc-muted">MITRE ID</th>
                                <th className="p-4 font-medium text-soc-muted">Evidence</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-soc-border">
                            {state.alerts.slice(0, 10).map((alert) => (
                                <tr key={alert.id} className="hover:bg-soc-border/30 transition-colors">
                                    <td className="p-4 whitespace-nowrap text-xs">{new Date(alert.timestamp).toLocaleTimeString()}</td>
                                    <td className="p-4">
                                        <span className={`px-2 py-1 rounded text-xs font-semibold
                                            ${alert.severity === 'Critical' ? 'bg-red-500/20 text-red-400' : ''}
                                            ${alert.severity === 'High' ? 'bg-orange-500/20 text-orange-400' : ''}
                                            ${alert.severity === 'Medium' ? 'bg-yellow-500/20 text-yellow-400' : ''}
                                        `}>
                                            {alert.severity}
                                        </span>
                                    </td>
                                    <td className="p-4 font-medium">{alert.ruleName}</td>
                                    <td className="p-4">
                                        <span className="px-2 py-1 bg-soc-border/50 rounded text-xs">{alert.mitreId}</span>
                                    </td>
                                    <td className="p-4 font-mono text-xs text-soc-muted truncate max-w-xs">{alert.evidence}</td>
                                </tr>
                            ))}
                            {state.alerts.length === 0 && (
                                <tr><td colSpan="5" className="p-8 text-center text-soc-muted">No alerts generated from provided data.</td></tr>
                            )}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    );
}

function App() {
  const [state, dispatch] = React.useReducer(reducer, initialState);

  return (
    <StateContext.Provider value={{ state, dispatch }}>
      <div className="min-h-screen bg-[#0f172a] bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-slate-900 via-[#0f172a] to-[#0f172a]">
        <nav className="border-b border-soc-border bg-soc-card/50 backdrop-blur-md sticky top-0 z-50">
          <div className="max-w-[1600px] mx-auto px-6 h-16 flex items-center justify-between">
            <div className="flex items-center gap-3 text-brand-500 font-bold text-xl tracking-wide cursor-pointer" onClick={() => dispatch({type: 'RESET'})}>
                <Icons.Shield />
                Sysmon<span className="text-white">Hunt</span>
            </div>
            {state.metadata && (
               <div className="flex items-center gap-4 text-sm text-soc-muted">
                   <span>Host: <span className="text-white">{state.metadata.hostname}</span></span>
                   <button onClick={() => dispatch({type: 'RESET'})} className="px-3 py-1.5 rounded-md hover:bg-soc-border transition-colors">Upload New</button>
               </div>
            )}
          </div>
        </nav>

        <main>
          {!state.parsedEvents.length ? <FileUploader /> : <Dashboard />}
        </main>
      </div>
    </StateContext.Provider>
  );
}

const root = ReactDOM.createRoot(document.getElementById('root'));
root.render(<App />);
