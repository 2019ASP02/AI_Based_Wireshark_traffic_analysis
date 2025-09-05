import React, { useState, useEffect } from 'react';
import axios from 'axios';
import './App.css';

function App() {
  const [uploadFile, setUploadFile] = useState(null);
  const [csvFilename, setCsvFilename] = useState('');
  const [analyzeFile, setAnalyzeFile] = useState(null);
  const [message, setMessage] = useState('');
  const [logs, setLogs] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(false);

  // Helper function to extract error message from various error formats
  const getErrorMessage = (err) => {
    if (err.code === 'ERR_NETWORK' || err.message.includes('Network Error')) {
      return 'Cannot connect to backend. Please ensure the server is running on http://localhost:8000.';
    }
    if (err.response?.data) {
      // Handle FastAPI validation errors (array of {type, loc, msg, input})
      if (Array.isArray(err.response.data)) {
        return err.response.data.map(e => e.msg).join('; ') || 'Validation error occurred';
      }
      // Handle standard FastAPI error with `detail`
      return err.response.data.detail || 'Unknown error occurred';
    }
    return err.message || 'An unexpected error occurred';
  };

  // Fetch logs from backend
  const fetchLogs = async () => {
    try {
      const res = await axios.get('http://localhost:8000/logs');
      setLogs(res.data.logs);
    } catch (err) {
      setMessage(getErrorMessage(err));
    }
  };

  // Handle auto-refresh for logs
  useEffect(() => {
    if (autoRefresh) {
      const interval = setInterval(fetchLogs, 5000); // Fetch every 5 seconds
      return () => clearInterval(interval); // Cleanup on unmount or toggle off
    }
  }, [autoRefresh]);

  const handleUploadConvert = async () => {
    if (!uploadFile) {
      setMessage('Please select a file to upload');
      return;
    }
    const formData = new FormData();
    formData.append('file', uploadFile);
    try {
      const res = await axios.post('http://localhost:8000/upload_convert', formData);
      setMessage(res.data.message);
      setCsvFilename(uploadFile.name.replace('.pcapng', '.csv'));
      await fetchLogs(); // Refresh logs after action
    } catch (err) {
      setMessage(getErrorMessage(err));
      await fetchLogs();
    }
  };

  const handleTrainModel = async () => {
    if (!csvFilename) {
      setMessage('Please enter a CSV filename');
      return;
    }
    try {
      const res = await axios.post('http://localhost:8000/train_model', 
        { csv_filename: csvFilename },
        { headers: { 'Content-Type': 'application/json' } }
      );
      setMessage(res.data.message);
      await fetchLogs();
    } catch (err) {
      setMessage(getErrorMessage(err));
      await fetchLogs();
    }
  };

  const handleAnalyze = async () => {
    if (!analyzeFile) {
      setMessage('Please select a file to analyze');
      return;
    }
    const formData = new FormData();
    formData.append('file', analyzeFile);
    try {
      const res = await axios.post('http://localhost:8000/analyze', formData);
      setMessage(`${res.data.message} - Anomalies: ${res.data.anomaly_count}`);
      await fetchLogs();
    } catch (err) {
      setMessage(getErrorMessage(err));
      await fetchLogs();
    }
  };

  return (
    <div className="container mx-auto p-4">
      <h1 className="text-2xl font-bold mb-4">AI-Powered Intrusion Detection System</h1>
      
      <div className="mb-6">
        <h2 className="text-xl font-semibold">1. Upload PCAPNG and Convert to CSV</h2>
        <input 
          type="file" 
          accept=".pcapng" 
          onChange={(e) => setUploadFile(e.target.files[0])} 
          className="border p-2 my-2" 
        />
        <button 
          onClick={handleUploadConvert} 
          className="bg-blue-500 text-white px-4 py-2 rounded hover:bg-blue-600"
        >
          Upload & Convert
        </button>
      </div>
      
      <div className="mb-6">
        <h2 className="text-xl font-semibold">2. Train Model (using converted CSV)</h2>
        <input 
          type="text" 
          value={csvFilename} 
          onChange={(e) => setCsvFilename(e.target.value)} 
          placeholder="Enter CSV filename" 
          className="border p-2 my-2 w-1/2" 
        />
        <button 
          onClick={handleTrainModel} 
          className="bg-green-500 text-white px-4 py-2 rounded hover:bg-green-600"
        >
          Train Model
        </button>
      </div>
      
      <div className="mb-6">
        <h2 className="text-xl font-semibold">3. Analyze New PCAPNG</h2>
        <input 
          type="file" 
          accept=".pcapng" 
          onChange={(e) => setAnalyzeFile(e.target.files[0])} 
          className="border p-2 my-2" 
        />
        <button 
          onClick={handleAnalyze} 
          className="bg-red-500 text-white px-4 py-2 rounded hover:bg-red-600"
        >
          Analyze
        </button>
      </div>
      
      <div className="mb-6">
        <h2 className="text-xl font-semibold">Logs</h2>
        <div className="flex items-center mb-2">
          <button 
            onClick={fetchLogs} 
            className="bg-purple-500 text-white px-4 py-2 rounded hover:bg-purple-600 mr-4"
          >
            Refresh Logs
          </button>
          <label className="flex items-center">
            <input 
              type="checkbox" 
              checked={autoRefresh} 
              onChange={() => setAutoRefresh(!autoRefresh)} 
              className="mr-2" 
            />
            Auto-refresh logs (every 5s)
          </label>
        </div>
        <pre className="bg-gray-100 p-4 rounded max-h-96 overflow-auto whitespace-pre-wrap">
          {logs || 'No logs available'}
        </pre>
      </div>
      
      {message && <p className="text-lg mt-4">{message}</p>}
    </div>
  );
}

export default App;