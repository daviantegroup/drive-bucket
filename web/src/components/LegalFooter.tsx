import React, { useState } from 'react';
import {
  Button,
  Content,
  Flex,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Title,
} from '@patternfly/react-core';
import { OverviewResponse } from '../api';
import { Logo } from './Logo';

interface Props {
  version?: string;
  commit?: string;
  overview?: OverviewResponse | null;
}

type ModalKind = 'terms' | 'privacy' | 'about' | null;

export const LegalFooter: React.FC<Props> = ({ version = '0.1.0', commit, overview }) => {
  const [openModal, setOpenModal] = useState<ModalKind>(null);
  const displayVersion = overview?.version || version;
  const displayCommit = overview?.commit || commit || 'local';

  return (
    <>
      <footer className="dbkt-footer">
        <div className="dbkt-footer-left">
          <span>drive-bucket {displayVersion}</span>
          <span aria-hidden="true">·</span>
          <span>Apache-2.0</span>
          <span aria-hidden="true">·</span>
          <span>Daviante Group</span>
        </div>
        <div className="dbkt-footer-links">
          <Button variant="link" isInline size="sm" onClick={() => setOpenModal('terms')}>
            Terms
          </Button>
          <Button variant="link" isInline size="sm" onClick={() => setOpenModal('privacy')}>
            Privacy &amp; Security
          </Button>
          <Button variant="link" isInline size="sm" onClick={() => setOpenModal('about')}>
            About
          </Button>
        </div>
      </footer>

      {/* Terms of Use Modal */}
      <Modal
        variant="medium"
        isOpen={openModal === 'terms'}
        onClose={() => setOpenModal(null)}
      >
        <ModalHeader title="Terms of Use" />
        <ModalBody>
          <Content>
            <p>
              <strong>drive-bucket</strong> is open-source software licensed under the{' '}
              <strong>Apache License, Version 2.0</strong> and is provided &ldquo;AS IS&rdquo;,
              without warranty of any kind, express or implied.
            </p>
            <h4>Operator Responsibilities</h4>
            <ul>
              <li>
                You are responsible for operating this instance in compliance with your Google
                Drive account terms and Google API Services Terms of Service.
              </li>
              <li>
                <strong>Encryption Key Custody:</strong> All files and metadata snapshots are
                encrypted locally using your 256-bit AES master key. If your master key is lost,
                encrypted data stored in Google Drive cannot be recovered.
              </li>
              <li>
                You are solely responsible for securing network access, TLS certificates,
                administrator credentials, and HashiCorp Vault integration for this deployment.
              </li>
            </ul>
            <h4>Trademark Notice</h4>
            <p>
              drive-bucket is an independent open-source project by Daviante Group and is not
              affiliated with, endorsed by, or sponsored by Google LLC. Google Drive is a trademark
              of Google LLC.
            </p>
          </Content>
        </ModalBody>
        <ModalFooter>
          <Button variant="primary" onClick={() => setOpenModal(null)}>
            Close
          </Button>
        </ModalFooter>
      </Modal>

      {/* Privacy & Security Policy Modal */}
      <Modal
        variant="medium"
        isOpen={openModal === 'privacy'}
        onClose={() => setOpenModal(null)}
      >
        <ModalHeader title="Privacy & Security Policy" />
        <ModalBody>
          <Content>
            <h4>Zero Telemetry &amp; Self-Hosted Architecture</h4>
            <p>
              drive-bucket runs entirely on your own infrastructure. It sends no analytics,
              telemetry, crash reports, or usage data to Daviante Group or any third party. Network
              traffic is strictly limited to your configured Google Drive API and optional
              HashiCorp Vault instance.
            </p>
            <h4>Client-Side Encryption</h4>
            <p>
              Every object and catalog snapshot is encrypted locally with AES-256-GCM using unique
              per-object derived keys before upload. Google Drive stores only encrypted ciphertext
              shards and never receives plaintext file contents or filenames.
            </p>
            <h4>Cookies &amp; Browser Storage</h4>
            <ul>
              <li>
                <strong>Session Cookie (<code>dbkt_session</code>):</strong> A single strictly
                necessary <code>HttpOnly</code>, <code>SameSite=Strict</code> cookie used solely to
                authenticate your administrator session.
              </li>
              <li>
                <strong>Local Storage (<code>dbkt_theme</code>):</strong> Stores your light/dark
                theme preference locally in your browser.
              </li>
            </ul>
            <h4>Security Reporting</h4>
            <p>
              To report a security vulnerability privately, please use the repository&rsquo;s{' '}
              <a
                href="https://github.com/daviantegroup/drive-bucket/security"
                target="_blank"
                rel="noopener noreferrer"
              >
                GitHub Security Advisories
              </a>{' '}
              or consult <code>SECURITY.md</code>.
            </p>
          </Content>
        </ModalBody>
        <ModalFooter>
          <Button variant="primary" onClick={() => setOpenModal(null)}>
            Close
          </Button>
        </ModalFooter>
      </Modal>

      {/* About Modal */}
      <Modal
        variant="small"
        isOpen={openModal === 'about'}
        onClose={() => setOpenModal(null)}
      >
        <ModalHeader>
          <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapMd' }}>
            <Logo size={36} />
            <div>
              <Title headingLevel="h2" size="xl">
                drive-bucket
              </Title>
              <Content component="small">Encrypted S3, FUSE3 &amp; NBD storage engine</Content>
            </div>
          </Flex>
        </ModalHeader>
        <ModalBody>
          <div className="dbkt-service-row">
            <span>Version</span>
            <strong>{displayVersion}</strong>
          </div>
          <div className="dbkt-service-row">
            <span>Commit</span>
            <span className="dbkt-mono">{displayCommit}</span>
          </div>
          {overview && (
            <>
              <div className="dbkt-service-row">
                <span>Storage Backend</span>
                <span>{overview.backend}</span>
              </div>
              <div className="dbkt-service-row">
                <span>S3 Endpoint</span>
                <span className="dbkt-mono">
                  {overview.public_s3_url || overview.s3_addr} ({overview.region})
                </span>
              </div>
              <div className="dbkt-service-row">
                <span>Secret Store</span>
                <span>{overview.vault_enabled ? 'HashiCorp Vault KV v2' : 'Local configuration'}</span>
              </div>
            </>
          )}
          <div className="dbkt-service-row">
            <span>Encryption</span>
            <span className="dbkt-mono">AES-256-GCM (DBK1)</span>
          </div>
          <div className="dbkt-service-row">
            <span>License</span>
            <span>Apache-2.0</span>
          </div>
          <div className="dbkt-service-row">
            <span>Source</span>
            <a
              href="https://github.com/daviantegroup/drive-bucket"
              target="_blank"
              rel="noopener noreferrer"
            >
              github.com/daviantegroup/drive-bucket
            </a>
          </div>
          <Content component="small" style={{ display: 'block', marginTop: 16 }}>
            © 2026 Daviante Group · UI built with PatternFly (MIT)
          </Content>
        </ModalBody>
        <ModalFooter>
          <Button variant="primary" onClick={() => setOpenModal(null)}>
            Close
          </Button>
        </ModalFooter>
      </Modal>
    </>
  );
};
