import {useRef, useState} from 'react';
import styles from './LogIngestion.module.css';

const SCHEMA_EXAMPLE = {
  assets: [
    {
      hostname: 'web-prod-01',
      os: 'Ubuntu 22.04',
      software: [{name: 'OpenSSH', version: '9.2p1'}]
    }
  ]
};

export default function LogUploadCard({
  busy,
  uploadError,
  onUploadFile,
  onDownloadSample
}) {
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef(null);

  async function handleFileSelect(file) {
    await onUploadFile(file);
    if (fileInputRef.current) fileInputRef.current.value = '';
  }

  return (
    <div className={styles.uploadLayout}>
      <section className={styles.card} style={{marginBottom: 0}}>
        <div className={styles.cardHeader}>
          <div>
            <h2>Upload Log Inventory</h2>
            <p className={styles.muted}>
              Upload a JSON asset file to match software against local rules, MongoDB posts, and NIST NVD.
            </p>
          </div>
        </div>

        <div
          className={`${styles.dropzone} ${dragging ? styles.dropzoneDragging : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            if (e.dataTransfer.files?.[0]) {
              handleFileSelect(e.dataTransfer.files[0]);
            }
          }}
        >
          <p className={styles.dropzoneTitle}>
            {busy ? 'Analyzing inventory...' : 'Drag and drop a .json file here, or choose a file'}
          </p>
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            className={styles.fileInput}
            disabled={busy}
            onChange={(e) => e.target.files?.[0] && handleFileSelect(e.target.files[0])}
          />
          <span className={styles.dropzoneHint}>
            JSON format, max 2 MB, 1-500 assets (up to 200 software entries per host)
          </span>
        </div>

        {uploadError && (
          <p className='error' role='alert' style={{maxWidth: '100%', marginTop: '0.85rem', marginBottom: 0}}>
            {uploadError}
          </p>
        )}

        <div className={styles.actionGroup} style={{marginTop: '0.9rem'}}>
          <button type='button' className='button' onClick={onDownloadSample}>
            Download sample JSON
          </button>
        </div>
      </section>

      <section className={`${styles.card} ${styles.schemaBox}`} style={{marginBottom: 0}}>
        <div className={styles.cardHeader} style={{marginBottom: '0.5rem'}}>
          <div>
            <h2>Expected JSON Format</h2>
            <p className={styles.muted}>Each asset needs a hostname, OS, and software list.</p>
          </div>
        </div>
        <pre className={styles.preBlock}>{JSON.stringify(SCHEMA_EXAMPLE, null, 2)}</pre>
        <p className={styles.footnote}>
          Note: version matching checks NVD CPE data and supported rules; vendor backports or host config can still affect applicability.
        </p>
      </section>
    </div>
  );
}
