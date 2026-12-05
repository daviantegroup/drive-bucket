import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  ClipboardCopy,
  ClipboardCopyButton,
  CodeBlock,
  CodeBlockAction,
  CodeBlockCode,
  Content,
  Flex,
  FlexItem,
  Form,
  FormGroup,
  FormHelperText,
  Grid,
  GridItem,
  HelperText,
  HelperTextItem,
  Label,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
  Title,
  ToggleGroup,
  ToggleGroupItem,
} from '@patternfly/react-core';
import { Table, Tbody, Td, Th, Thead, Tr } from '@patternfly/react-table';
import { KeyIcon, PlusCircleIcon, TrashIcon } from '@patternfly/react-icons';
import { OverviewResponse, S3KeyItem, api, copyText, errorMessage } from '../api';

type ToastFn = (title: string, variant?: 'success' | 'danger' | 'info' | 'warning') => void;

interface Props {
  data: OverviewResponse;
  onToast: ToastFn;
}

export const QuickConnectView: React.FC<Props> = ({ data, onToast }) => {
  const s3Url = data.public_s3_url || 'http://127.0.0.1:9000';
  const region = data.region || 'us-east-1';

  const [keys, setKeys] = useState<S3KeyItem[]>([]);
  const [keysLoading, setKeysLoading] = useState(true);
  const [createOpen, setCreateOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [newRole, setNewRole] = useState<'readonly' | 'readwrite' | 'admin'>('readonly');
  const [newBuckets, setNewBuckets] = useState('*');
  const [createdKey, setCreatedKey] = useState<S3KeyItem | null>(null);
  const [revoking, setRevoking] = useState<string | null>(null);

  const loadKeys = useCallback(async () => {
    try {
      const res = await api.listS3Keys();
      setKeys(res.keys || []);
    } catch {
      // Non-fatal if endpoint unavailable
    } finally {
      setKeysLoading(false);
    }
  }, []);

  useEffect(() => {
    loadKeys();
  }, [loadKeys]);

  const handleCreateKey = async () => {
    const trimmedName = newName.trim();
    if (!trimmedName) {
      onToast('Enter a key name', 'warning');
      return;
    }
    const bucketList = newBuckets
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    setCreating(true);
    try {
      const created = await api.createS3Key(trimmedName, newRole, bucketList.length > 0 ? bucketList : ['*']);
      setCreatedKey(created);
      setCreateOpen(false);
      setNewName('');
      setNewRole('readonly');
      setNewBuckets('*');
      onToast(`Created S3 key "${created.name}"`, 'success');
      loadKeys();
    } catch (err) {
      onToast(errorMessage(err, 'Failed to create S3 key'), 'danger');
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (accessKey: string) => {
    setRevoking(accessKey);
    try {
      await api.deleteS3Key(accessKey);
      onToast(`Revoked access key ${accessKey}`, 'success');
      loadKeys();
    } catch (err) {
      onToast(errorMessage(err, 'Failed to revoke key'), 'danger');
    } finally {
      setRevoking(null);
    }
  };

  const snippets = [
    {
      id: 'quadlet',
      title: 'Podman Quadlet (.volume)',
      code: `[Volume]
VolumeName=gdrive-media
Driver=drive-bucket
PodmanArgs=--opt bucket=media --opt readonly=true`,
    },
    {
      id: 'restic',
      title: 'Restic',
      code: `export AWS_ACCESS_KEY_ID="<your-s3-access-key>"
export AWS_SECRET_ACCESS_KEY="<your-s3-secret-key>"
export RESTIC_REPOSITORY="s3:${s3Url}/backups/homelab"
restic init && restic backup ~/immich/library`,
    },
    {
      id: 'awscli',
      title: 'AWS CLI',
      code: `aws --endpoint-url ${s3Url} --region ${region} s3 ls
aws --endpoint-url ${s3Url} --region ${region} s3 cp ./archive.tar.zst s3://backups/`,
    },
    {
      id: 'fuse',
      title: 'systemd FUSE3 mount',
      code: `sudo systemctl enable --now drive-bucket-mount@media.service
ls -la /mnt/drive-bucket/media`,
    },
  ];

  const handleCopy = async (title: string, code: string) => {
    const ok = await copyText(code);
    if (ok) {
      onToast(`Copied ${title}`, 'success');
    } else {
      onToast('Copy failed. Select the text and copy it manually.', 'warning');
    }
  };

  const roleColor = (r: string) => (r === 'admin' ? 'purple' : r === 'readwrite' ? 'blue' : 'green');

  return (
    <Flex direction={{ default: 'column' }} gap={{ default: 'gapMd' }}>
      <div>
        <Title headingLevel="h1" size="xl">
          Connect
        </Title>
        <Content component="small" className="dbkt-mono">
          {s3Url} · {region}
        </Content>
      </div>

      <Card>
        <CardTitle>
          <Flex
            justifyContent={{ default: 'justifyContentSpaceBetween' }}
            alignItems={{ default: 'alignItemsCenter' }}
            gap={{ default: 'gapSm' }}
          >
            <FlexItem>
              <Title headingLevel="h2" size="md">
                <KeyIcon style={{ marginRight: 8 }} />
                Scoped S3 Access Keys
              </Title>
            </FlexItem>
            <FlexItem>
              <Button
                variant="primary"
                size="sm"
                icon={<PlusCircleIcon />}
                onClick={() => setCreateOpen(true)}
              >
                Create access key
              </Button>
            </FlexItem>
          </Flex>
        </CardTitle>
        <CardBody>
          <div className="dbkt-table-wrap">
            <Table aria-label="S3 access keys" variant="compact">
              <Thead>
                <Tr>
                  <Th>Name</Th>
                  <Th>Access key</Th>
                  <Th>Role</Th>
                  <Th>Bucket scope</Th>
                  <Th>Source</Th>
                  <Th screenReaderText="Actions" />
                </Tr>
              </Thead>
              <Tbody>
                {keysLoading ? (
                  <Tr>
                    <Td colSpan={6}>Loading keys…</Td>
                  </Tr>
                ) : (
                  keys.map((k) => (
                    <Tr key={k.access_key}>
                      <Td dataLabel="Name">{k.name || 'Unnamed'}</Td>
                      <Td dataLabel="Access key">
                        <code className="dbkt-mono">{k.access_key}</code>
                      </Td>
                      <Td dataLabel="Role">
                        <Label isCompact color={roleColor(k.role)}>
                          {k.role}
                        </Label>
                      </Td>
                      <Td dataLabel="Bucket scope">
                        {!k.buckets || k.buckets.length === 0 || k.buckets.includes('*')
                          ? 'All buckets (*)'
                          : k.buckets.join(', ')}
                      </Td>
                      <Td dataLabel="Source">
                        <Label isCompact color={k.managed ? 'teal' : 'grey'}>
                          {k.managed ? 'Managed' : 'Config'}
                        </Label>
                      </Td>
                      <Td isActionCell>
                        {k.managed && (
                          <Button
                            variant="plain"
                            isDanger
                            aria-label={`Revoke ${k.access_key}`}
                            isDisabled={revoking === k.access_key}
                            onClick={() => handleRevoke(k.access_key)}
                          >
                            <TrashIcon />
                          </Button>
                        )}
                      </Td>
                    </Tr>
                  ))
                )}
              </Tbody>
            </Table>
          </div>
        </CardBody>
      </Card>

      <Grid hasGutter>
        {snippets.map((s) => (
          <GridItem xl={6} span={12} key={s.id} style={{ minWidth: 0 }}>
            <Card isFullHeight>
              <CardTitle>
                <Title headingLevel="h2" size="md">
                  {s.title}
                </Title>
              </CardTitle>
              <CardBody>
                <CodeBlock
                  className="dbkt-code"
                  actions={
                    <CodeBlockAction>
                      <ClipboardCopyButton
                        id={`copy-${s.id}`}
                        textId={`code-${s.id}`}
                        aria-label={`Copy ${s.title}`}
                        variant="plain"
                        onClick={() => handleCopy(s.title, s.code)}
                      >
                        Copy to clipboard
                      </ClipboardCopyButton>
                    </CodeBlockAction>
                  }
                >
                  <CodeBlockCode id={`code-${s.id}`}>{s.code}</CodeBlockCode>
                </CodeBlock>
              </CardBody>
            </Card>
          </GridItem>
        ))}
      </Grid>

      <Modal
        variant="small"
        isOpen={createOpen}
        onClose={() => !creating && setCreateOpen(false)}
        aria-labelledby="create-s3key-title"
      >
        <ModalHeader
          title="Create scoped S3 access key"
          labelId="create-s3key-title"
          description="Issue a least-privilege key pair for an app, backup job, or read-only client. Keys are stored encrypted at rest."
        />
        <ModalBody>
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              handleCreateKey();
            }}
          >
            <FormGroup label="Name" isRequired fieldId="s3key-name">
              <TextInput
                id="s3key-name"
                value={newName}
                onChange={(_e, v) => setNewName(v)}
                placeholder="e.g. Restic Nightly Backup"
                isRequired
              />
            </FormGroup>
            <FormGroup label="Permission role" fieldId="s3key-role">
              <ToggleGroup aria-label="S3 key role" isCompact>
                {(['readonly', 'readwrite', 'admin'] as const).map((r) => (
                  <ToggleGroupItem
                    key={r}
                    text={r === 'readonly' ? 'Read-only' : r === 'readwrite' ? 'Read / Write' : 'Admin'}
                    isSelected={newRole === r}
                    onChange={() => setNewRole(r)}
                  />
                ))}
              </ToggleGroup>
            </FormGroup>
            <FormGroup label="Allowed buckets" fieldId="s3key-buckets">
              <TextInput
                id="s3key-buckets"
                value={newBuckets}
                onChange={(_e, v) => setNewBuckets(v)}
                placeholder="* or comma-separated bucket names (e.g. backups, media)"
              />
              <FormHelperText>
                <HelperText>
                  <HelperTextItem>
                    Use <code>*</code> for all buckets, or list specific bucket names separated by commas.
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            isLoading={creating}
            isDisabled={creating || !newName.trim()}
            onClick={handleCreateKey}
          >
            Create key
          </Button>
          <Button variant="link" isDisabled={creating} onClick={() => setCreateOpen(false)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      <Modal
        variant="small"
        isOpen={Boolean(createdKey)}
        onClose={() => setCreatedKey(null)}
        aria-labelledby="created-s3key-title"
      >
        <ModalHeader title="S3 access key created" labelId="created-s3key-title" />
        <ModalBody>
          <Alert
            variant="warning"
            isInline
            title="Copy the secret key now — it will not be shown again."
            style={{ marginBottom: 16 }}
          />
          {createdKey && (
            <Form>
              <FormGroup label="Access Key ID" fieldId="created-ak">
                <ClipboardCopy isReadOnly hoverTip="Copy" clickTip="Copied">
                  {createdKey.access_key}
                </ClipboardCopy>
              </FormGroup>
              <FormGroup label="Secret Access Key" fieldId="created-sk">
                <ClipboardCopy isReadOnly hoverTip="Copy" clickTip="Copied">
                  {createdKey.secret_key || ''}
                </ClipboardCopy>
              </FormGroup>
            </Form>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="primary" onClick={() => setCreatedKey(null)}>
            Done
          </Button>
        </ModalFooter>
      </Modal>
    </Flex>
  );
};
