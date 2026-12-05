import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  CardBody,
  EmptyState,
  EmptyStateBody,
  Flex,
  FlexItem,
  Label,
  Spinner,
  Title,
} from '@patternfly/react-core';
import { Table, Thead, Tr, Th, Tbody, Td } from '@patternfly/react-table';
import { SyncAltIcon } from '@patternfly/react-icons';
import { VolumeInfo, api, errorMessage } from '../api';

export const VolumesView: React.FC = () => {
  const [enabled, setEnabled] = useState(false);
  const [volumes, setVolumes] = useState<VolumeInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.listVolumes();
      setEnabled(res.volume_plugin_enabled);
      setVolumes(res.volumes || []);
    } catch (err) {
      setError(errorMessage(err, 'Failed to load volumes.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <Flex direction={{ default: 'column' }} gap={{ default: 'gapMd' }}>
      <Flex
        justifyContent={{ default: 'justifyContentSpaceBetween' }}
        alignItems={{ default: 'alignItemsCenter' }}
        gap={{ default: 'gapMd' }}
      >
        <FlexItem>
          <Title headingLevel="h1" size="xl">
            Volumes
          </Title>
        </FlexItem>
        <FlexItem>
          <Button variant="secondary" icon={<SyncAltIcon />} isLoading={loading} isDisabled={loading} onClick={load}>
            Refresh
          </Button>
        </FlexItem>
      </Flex>

      {error && (
        <Alert
          variant="danger"
          isInline
          title="Could not load volumes"
          actionLinks={
            <Button variant="link" isInline onClick={load}>
              Retry
            </Button>
          }
        >
          {error}
        </Alert>
      )}

      <Card>
        <CardBody>
          {loading && volumes.length === 0 ? (
            <Flex justifyContent={{ default: 'justifyContentCenter' }} style={{ padding: 32 }}>
              <Spinner aria-label="Loading volumes" />
            </Flex>
          ) : volumes.length === 0 ? (
            <EmptyState titleText={enabled ? 'No volumes found' : 'Volume plugin disabled'} headingLevel="h2">
              <EmptyStateBody>
                {enabled ? (
                  <code className="dbkt-mono">
                    podman volume create --driver drive-bucket --opt bucket=media --opt readonly=true gdrive-media
                  </code>
                ) : (
                  'Set DBKT_VOLUME_PLUGIN_ENABLED=true to enable the Podman volume driver.'
                )}
              </EmptyStateBody>
            </EmptyState>
          ) : (
            <Table aria-label="Podman volumes" variant="compact">
              <Thead>
                <Tr>
                  <Th>Volume</Th>
                  <Th>Bucket</Th>
                  <Th>Mountpoint</Th>
                  <Th modifier="nowrap">Mode</Th>
                  <Th modifier="nowrap">Status</Th>
                </Tr>
              </Thead>
              <Tbody>
                {volumes.map((v) => (
                  <Tr key={v.name}>
                    <Td dataLabel="Volume">
                      <strong>{v.name}</strong>
                    </Td>
                    <Td dataLabel="Bucket" className="dbkt-mono">
                      {v.bucket}
                    </Td>
                    <Td dataLabel="Mountpoint" className="dbkt-mono">
                      {v.mountpoint}
                    </Td>
                    <Td dataLabel="Mode" modifier="nowrap">
                      {v.read_only ? 'Read-only' : 'Read/write'}
                    </Td>
                    <Td dataLabel="Status" modifier="nowrap">
                      <Label isCompact color={v.mounted ? 'green' : 'grey'}>
                        {v.mounted ? `Mounted · ${v.ref_count} ref${v.ref_count === 1 ? '' : 's'}` : 'Idle'}
                      </Label>
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </CardBody>
      </Card>
    </Flex>
  );
};
