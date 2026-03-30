import React, { useState } from "react";
import "./App.css";

const features = [
  'Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets',
  'Total Length of Bwd Packets','Fwd Packet Length Max','Fwd Packet Length Min','Fwd Packet Length Mean',
  'Fwd Packet Length Std','Bwd Packet Length Max','Bwd Packet Length Min','Bwd Packet Length Mean',
  'Bwd Packet Length Std','Flow Bytes/s','Flow Packets/s','Flow IAT Mean','Flow IAT Std','Flow IAT Max',
  'Flow IAT Min','Fwd IAT Total','Fwd IAT Mean','Fwd IAT Std','Fwd IAT Max','Fwd IAT Min','Bwd IAT Total',
  'Bwd IAT Mean','Bwd IAT Std','Bwd IAT Max','Bwd IAT Min','Fwd PSH Flags','Bwd PSH Flags','Fwd URG Flags',
  'Bwd URG Flags','Min Packet Length','Max Packet Length','Packet Length Mean','Packet Length Std',
  'Packet Length Variance','FIN Flag Count','SYN Flag Count','RST Flag Count','ACK Flag Count',
  'Active Mean','Active Std','Idle Mean','Idle Std'
];

function App() {
  const [attackType, setAttackType] = useState("DrDoS_DNS");
  const [generatedData, setGeneratedData] = useState([]);
  const [plotImages, setPlotImages] = useState([]);
  const [pcapUrl, setPcapUrl] = useState("");
  const [pcapStatus, setPcapStatus] = useState("");
  const [loadingPcap, setLoadingPcap] = useState(false);
  const [loadingTest, setLoadingTest] = useState(false);
  const [selectedRow, setSelectedRow] = useState(null);

  const attackOptions = [
    { label: "DNS", value: "DrDoS_DNS" },
    { label: "UDP", value: "DrDoS_UDP" },
    { label: "SYN", value: "Syn" },
  ];

  const handleGenerateClick = async () => {
    setPcapUrl("");
    setPcapStatus("");
    setSelectedRow(null);
    setLoadingPcap(false);
    setLoadingTest(false);
    const response = await fetch("http://localhost:5000/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ attack_type: attackType, n: 5 }),
    });
    const data = await response.json();
    setGeneratedData(data.samples);
    const baseUrl = "http://localhost:5000";
    const plotImgs = (data.plot_urls || []).map(url =>
      url.startsWith("/") ? baseUrl + url : url
    );
    setPlotImages(plotImgs);
  };

  const handlePcapClick = async () => {
    setPcapStatus("");
    setLoadingPcap(true);
    setPcapUrl("");
    try {
      const resp = await fetch("http://localhost:5000/create_pcap", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ features: generatedData }),
      });
      const result = await resp.json();
      if (result.status === "pcap_created" && result.pcap_url) {
        setPcapUrl("http://localhost:5000" + result.pcap_url);
        setPcapStatus("PCAP generated!");
      } else {
        setPcapStatus("Error generating PCAP file");
      }
    } catch (err) {
      setPcapStatus("Error generating PCAP file");
    }
    setLoadingPcap(false);
  };

  // New handler: Test on Server
  const handleTestServerClick = async () => {
    setPcapStatus("");
    setLoadingTest(true);
    setSelectedRow(null);
    setPcapUrl("");
    try {
      const resp = await fetch("http://localhost:5000/test_on_server", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ attack_type: attackType, n: 5 }),
      });
      const result = await resp.json();
      if (result.status === "pcap_created_and_sent" && typeof result.selected_record_index === "number") {
        setPcapStatus("Attack packets sent and PCAP generated!");
        setPcapUrl("http://localhost:5000" + result.pcap_url);
        setSelectedRow(result.selected_record_index);
        setGeneratedData(result.samples); // in case data changed
      } else {
        setPcapStatus("Error testing on server");
      }
    } catch (err) {
      setPcapStatus("Error testing on server");
    }
    setLoadingTest(false);
  };

  return (
    <div className="app-container" style={{ maxWidth: 1400, margin: "0 auto", padding: 24 }}>
      <div className="header-section" style={{ display: "flex", alignItems: "center", marginBottom: 20, gap: 16 }}>
        <h2 style={{ marginRight: 32 }}>Conditional DoS Data Generator</h2>
        <label htmlFor="attack-select" style={{ fontWeight: 500 }}>Select Attack Type:</label>
        <select
          id="attack-select"
          value={attackType}
          style={{ marginRight: 12, padding: "4px 12px" }}
          onChange={e => setAttackType(e.target.value)}
        >
          {attackOptions.map(opt => (
            <option key={opt.value} value={opt.value}>{opt.label}</option>
          ))}
        </select>
        <button onClick={handleGenerateClick} style={{ marginRight: 8 }}>Generate</button>
      </div>
      <div className="display-section" style={{ display: "flex", gap: 40, alignItems: "flex-start" }}>
        {/* Data Table + buttons */}
        <div className="data-table-container" style={{ flex: 2 }}>
          <h3>Generated Synthetic Data</h3>
          {generatedData.length > 0 ? (
            <>
              <table className="data-table" style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
                <thead>
                  <tr>
                    {features.map((feat, idx) => (
                      <th align="left" key={idx} style={{ padding: "2px 4px", borderBottom: "1px solid #ddd" }}>{feat}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {generatedData.map((row, rowIdx) => (
                    <tr
                      key={rowIdx}
                      style={selectedRow === rowIdx ? { background: '#fffbe6', border: "2px solid #f5ad42" } : {}}
                    >
                      {row.map((val, i) => (
                        <td key={i} style={{ padding: "2px 4px" }}>{Number(val).toFixed(4)}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
              <div style={{ marginTop: 16, display: "flex", gap: 18, alignItems: "center" }}>
                <button onClick={handlePcapClick} disabled={loadingPcap || generatedData.length === 0}>
                  {loadingPcap ? "Generating..." : "Generate PCAP"}
                </button>
                <button onClick={handleTestServerClick} disabled={generatedData.length === 0 || loadingTest || loadingPcap} style={{ background: '#e35609', color: 'white' }}>
                  {loadingTest ? "Testing..." : "Test on Server"}
                </button>
                {pcapStatus && <span style={{ marginLeft: 8, fontWeight: 500, color: pcapStatus.includes("Error") ? "#b00020" : "#20630d" }}>{pcapStatus}</span>}
                {pcapUrl && (
                  <span style={{ marginLeft: 12 }}>
                    <a href={pcapUrl} download="synthetic_attack.pcap">Download PCAP</a>
                  </span>
                )}
              </div>
            </>
          ) : (
            <div style={{ color: '#888' }}>No data yet. Click Generate to see results.</div>
          )}
        </div>
        {/* Plot image(s) */}
        <div style={{ flex: 1, textAlign: 'center' }}>
          <h3 style={{ marginTop: 0 }}>Model Evaluation Plot</h3>
          {plotImages.map((img, idx) =>
            img ? (
              <img
                key={idx}
                className="plot-image"
                src={img}
                alt={`Plot ${idx + 1}`}
                style={{ width: "90%", maxHeight: 270, marginBottom: 18, borderRadius: 10, boxShadow: "0 2px 6px #ddd" }}
              />
            ) : null
          )}
        </div>
      </div>
    </div>
  );
}

export default App;
