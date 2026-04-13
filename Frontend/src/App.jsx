import React, { useState } from 'react';

// --- COMPONENTS ---

// 1. Navigation Bar
const Navbar = () => (
  <nav className="bg-slate-900 text-white shadow-xl border-b border-slate-700 sticky top-0 z-50">
    <div className="container mx-auto px-6 py-4 flex justify-between items-center">
      <div className="flex items-center gap-3">
        <div className="bg-blue-600 p-2 rounded-lg shadow-lg shadow-blue-500/50">
          <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"></path>
          </svg>
        </div>
        <h1 className="text-2xl font-bold tracking-tight">EASY-<span className="text-blue-400">SIEM</span></h1>
      </div>
      <div className="flex items-center gap-4">
        <span className="px-3 py-1 bg-green-500/10 text-green-400 text-xs font-bold rounded-full border border-green-500/20 flex items-center gap-2 backdrop-blur-sm">
          <span className="w-2 h-2 bg-green-500 rounded-full animate-pulse"></span> 
          AGENT ACTIVE
        </span>
      </div>
    </div>
  </nav>
);

// 2. Severity Badge (Handles colors based on risk)
const SeverityBadge = ({ severity }) => {
  // Handle mixed keys from backend (predicted_severity vs predicted criticality)
  const label = severity?.toUpperCase() || "UNKNOWN";
  
  const colors = {
    'CRITICAL': 'bg-red-100 text-red-700 border-red-200 ring-red-500/20',
    'HIGH': 'bg-orange-100 text-orange-700 border-orange-200 ring-orange-500/20',
    'MEDIUM': 'bg-yellow-100 text-yellow-700 border-yellow-200 ring-yellow-500/20',
    'LOW': 'bg-blue-100 text-blue-700 border-blue-200 ring-blue-500/20'
  };
  const defaultColor = 'bg-gray-100 text-gray-700 border-gray-200';
  
  return (
    <span className={`px-3 py-1 rounded-full text-xs font-bold border ring-4 ring-opacity-20 ${colors[label] || defaultColor}`}>
      {label}
    </span>
  );
};

// 3. Table Row Component
const VulnerabilityRow = ({ item }) => {
  // Helper to safely get data regardless of which endpoint (scan vs remediate) returned it
  const appName = item.app_name || item["Application Name"];
  const version = item.version || item["Version"];
  const severity = item.predicted_severity || item["predicted criticality"];
  const cveId = item.cve_id || "Analyzing...";
  const description = item.description || item["Vulnerability description"];
  const patchRec = item["Patch recommendation"];
  const processSteps = item["Process"];

  return (
    <tr className="group hover:bg-slate-50 transition-all duration-200 border-b border-slate-100 last:border-0">
      <td className="p-5 align-top">
        <div className="font-bold text-slate-800 text-lg group-hover:text-blue-600 transition-colors">
          {appName}
        </div>
        <div className="text-xs font-mono text-slate-500 mt-1 bg-slate-100 inline-block px-2 py-0.5 rounded">
          v{version}
        </div>
      </td>
      
      <td className="p-5 align-top">
        <SeverityBadge severity={severity} />
        {/* Only show CVE if it's not the detailed AI view */}
        {!patchRec && (
          <div className="text-xs text-slate-400 mt-3 font-mono tracking-wider">
            {cveId}
          </div>
        )}
      </td>
      
      <td className="p-5 align-top">
        <p className="text-sm text-slate-600 leading-relaxed mb-3">
          {description}
        </p>
        
        {/* AI Recommendations Section - Only appears after clicking 'Get AI Patches' */}
        {(patchRec || processSteps) && (
          <div className="mt-4 bg-gradient-to-r from-blue-50 to-indigo-50 border border-blue-100 rounded-xl p-4 shadow-sm animate-fade-in">
            <div className="flex items-start gap-3">
              <div className="bg-white p-1.5 rounded-full shadow-sm text-xl">🤖</div>
              <div className="w-full">
                <h4 className="text-xs font-bold text-blue-800 uppercase tracking-wide mb-1">
                  Gemini Recommendation
                </h4>
                <p className="text-sm text-blue-900 font-semibold mb-3">
                  {patchRec}
                </p>
                
                {processSteps && (
                  <div className="bg-white/80 rounded-lg p-3 text-xs text-slate-700 border border-blue-100 font-mono whitespace-pre-line leading-relaxed shadow-inner">
                    {processSteps}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </td>
    </tr>
  );
};

// --- MAIN APPLICATION ---

const App = () => {
  const [results, setResults] = useState([]);
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState("System Ready");
  const [scanComplete, setScanComplete] = useState(false);
  const [aiComplete, setAiComplete] = useState(false);

  // Configure Backend URL
  const BACKEND_URL = "http://127.0.0.1:5000";

  const handleScan = async () => {
    setLoading(true);
    setStatus("Scanning Registry & Analyzing Vulnerabilities...");
    setResults([]);
    setScanComplete(false);
    setAiComplete(false);

    try {
      const response = await fetch(`${BACKEND_URL}/scan`);
      const data = await response.json();
      
      if (data.error) throw new Error(data.error);
      
      setResults(data);
      setStatus(data.length === 0 ? "System Clean! No Threats Found." : `Scan Complete. Found ${data.length} Vulnerabilities.`);
      setScanComplete(true);
    } catch (err) {
      setStatus("Error: " + err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleRemediate = async () => {
    setLoading(true);
    setStatus("Consulting Gemini AI for Patch Strategies...");
    
    try {
      const response = await fetch(`${BACKEND_URL}/remediate`, { method: 'POST' });
      const data = await response.json();
      
      if (data.error) throw new Error(data.error);

      setResults(data);
      setStatus("AI Analysis Complete. Remediation Steps Generated.");
      setAiComplete(true);
    } catch (err) {
      setStatus("Error generating patches: " + err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-800 font-sans">
      <Navbar />

      <main className="flex-grow container mx-auto px-4 md:px-6 py-10 max-w-6xl">
        
        {/* Status & Control Panel */}
        <div className="bg-white rounded-2xl shadow-xl shadow-slate-200/50 border border-slate-100 p-8 mb-10 transform transition-all hover:shadow-2xl">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-6">
            
            {/* Status Text */}
            <div>
              <h2 className="text-3xl font-bold text-slate-800 mb-2">System Scanner</h2>
              <div className="flex items-center gap-2 text-slate-500">
                <span className={`w-2.5 h-2.5 rounded-full ${loading ? 'bg-blue-500 animate-ping' : 'bg-slate-400'}`}></span>
                <span className="font-medium">{status}</span>
              </div>
            </div>
            
            {/* Action Buttons */}
            <div className="flex flex-col sm:flex-row gap-4">
              <button 
                onClick={handleScan} 
                disabled={loading}
                className={`group relative px-8 py-3 rounded-xl font-bold text-white shadow-lg shadow-blue-500/30 transition-all duration-300 transform hover:-translate-y-1 active:translate-y-0 disabled:opacity-70 disabled:cursor-not-allowed ${loading ? 'bg-slate-400' : 'bg-gradient-to-r from-blue-600 to-blue-500 hover:from-blue-500 hover:to-blue-400'}`}
              >
                {loading && !scanComplete ? (
                  <span className="flex items-center gap-2">
                    <svg className="animate-spin h-5 w-5 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                    </svg>
                    Scanning...
                  </span>
                ) : (
                  <span className="flex items-center gap-2">Start Scan</span>
                )}
              </button>

              <button 
                onClick={handleRemediate} 
                disabled={!scanComplete || loading || aiComplete}
                className={`group px-8 py-3 rounded-xl font-bold text-white shadow-lg transition-all duration-300 transform hover:-translate-y-1 active:translate-y-0 flex items-center justify-center gap-2 disabled:opacity-50 disabled:shadow-none disabled:cursor-not-allowed ${!scanComplete || loading || aiComplete ? 'bg-slate-300 text-slate-500' : 'bg-gradient-to-r from-violet-600 to-purple-600 hover:from-violet-500 hover:to-purple-500 shadow-purple-500/30'}`}
              >
                {loading && scanComplete ? (
                   <span className="flex items-center gap-2">
                     <span className="animate-pulse">Thinking...</span>
                   </span>
                ) : (
                   <> Get AI Patches</>
                )}
              </button>
            </div>
          </div>

          {/* Loading Bar */}
          {loading && (
            <div className="mt-8 h-1 w-full bg-slate-100 rounded-full overflow-hidden">
              <div className="h-full bg-blue-500 animate-[translateX(-100%)_infinite_1.5s_linear] w-1/3 rounded-full"></div>
            </div>
          )}
        </div>

        {/* Results Area */}
        {results.length > 0 && (
          <div className="bg-white rounded-2xl shadow-xl shadow-slate-200/50 border border-slate-100 overflow-hidden animate-fade-in">
            <div className="px-8 py-6 border-b border-slate-100 bg-slate-50/50 flex justify-between items-center">
              <h3 className="font-bold text-slate-700 text-lg">Detailed Findings</h3>
              <span className="bg-white px-3 py-1 rounded-md border border-slate-200 text-xs font-mono text-slate-500 shadow-sm">
                {results.length} Threats Detected
              </span>
            </div>
            
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-50/80 text-slate-500 text-xs uppercase tracking-wider border-b border-slate-100">
                    <th className="p-5 font-semibold w-1/4">Affected Asset</th>
                    <th className="p-5 font-semibold w-1/6">Risk Level</th>
                    <th className="p-5 font-semibold">Description & AI Analysis</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 bg-white">
                  {results.map((item, index) => (
                    <VulnerabilityRow key={index} item={item} />
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Initial Empty State */}
        {results.length === 0 && !loading && (
          <div className="text-center py-24 px-4">
            <div className="bg-white w-24 h-24 rounded-full flex items-center justify-center mx-auto mb-6 shadow-xl shadow-blue-100 text-5xl border border-slate-100">
              🛡️
            </div>
            <h3 className="text-xl font-bold text-slate-800 mb-2">System Secure & Ready</h3>
            <p className="text-slate-500 max-w-md mx-auto">
              Click the <span className="font-bold text-blue-600">Start Scan</span> button above to initiate a comprehensive vulnerability assessment of your Windows environment.
            </p>
          </div>
        )}

      </main>
    </div>
  );
};

export default App;