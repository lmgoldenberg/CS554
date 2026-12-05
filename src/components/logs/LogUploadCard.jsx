import {useRef, useState} from 'react';
import styles from './LogIngestion.module.css';
import {
  AlertTriangleIcon,
  ArrowUpRightIcon,
  DatabaseIcon,
  DownloadIcon,
  FileJsonIcon,
  UploadIcon
} from './Icons.jsx';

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
  sampleLog,
  onUploadFile,
  onDownloadSample,
  onOpenSchemaModal
}) {
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef(null);

  async function handleFileSelect(file) {
    await onUploadFile(file);
    if (fileInputRef.current) fileInputRef.current.value = '';
  }

  return (
    <div className={styles.analysisGrid}>
      <section className={styles.panel}>
        <div className={styles.panelHeader}>
          <div>
            <h2 className={styles.panelTitle}>New vulnerability analysis</h2>
            <p className={styles.panelDesc}>
              Ingest a structured JSON log and match detected software versions against CVE rules.
            </p>
          </div>
          <span className={styles.subtlePill}>
            <DatabaseIcon size={13} />
            MongoDB persisted
          </span>
        </div>

        <input
          ref={fileInputRef}
          type="file"
          accept=".json,application/json"
          hidden
          onChange={(e) => e.target.files?.[0] && handleFileSelect(e.target.files[0])}
        />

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
          <span className={styles.uploadIcon}>
            <UploadIcon size={25} />
          </span>
          <h3 className={styles.dropzoneTitle}>
            {busy ? 'Analyzing your inventory…' : 'Drop your JSON file here'}
          </h3>
          <p className={styles.dropzoneSub}>or select a file from your device</p>
          <button
            type="button"
            className={`${styles.button} ${styles.buttonPrimary}`}
            disabled={busy}
            onClick={() => fileInputRef.current?.click()}
          >
            Choose file
          </button>
          <span className={styles.dropzoneHint}>
            JSON format · Maximum 2 MB · Up to 500 assets
          </span>
        </div>

        {uploadError && (
          <div className={styles.errorBanner} role="alert">
            <AlertTriangleIcon size={16} />
            <span>{uploadError}</span>
          </div>
        )}

        <div className={styles.uploadFooter}>
          <FileJsonIcon size={17} />
          <span>Need a starting point?</span>
          <div className={styles.uploadFooterActions}>
            <button type="button" className={styles.textLink} onClick={onDownloadSample}>
              Download sample JSON <DownloadIcon size={13} />
            </button>
          </div>
        </div>
      </section>

      <section className={`${styles.panel} ${styles.schemaPanel}`}>
        <h2>A simple, structured format</h2>
        <p>Include a hostname, operating system, and software versions for each asset.</p>
        <pre className={styles.preBlock}>{JSON.stringify(SCHEMA_EXAMPLE, null, 2)}</pre>
        <div className={styles.schemaActions}>
          <button type="button" className={styles.textLink} onClick={onOpenSchemaModal}>
            View schema &amp; analysis scope <ArrowUpRightIcon size={14} />
          </button>
        </div>
      </section>
    </div>
  );
}
