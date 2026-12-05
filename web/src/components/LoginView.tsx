import React, { useState } from 'react';
import {
  Alert,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Content,
  Flex,
  LoginForm,
} from '@patternfly/react-core';
import { api, errorMessage } from '../api';
import { Logo } from './Logo';
import { LegalFooter } from './LegalFooter';

interface Props {
  notice?: string;
  onSuccess: (username: string) => void;
}

export const LoginView: React.FC<Props> = ({ notice, onSuccess }) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [touched, setTouched] = useState(false);
  const [loading, setLoading] = useState(false);

  const userMissing = touched && !username.trim();
  const passMissing = touched && !password;

  const handleSubmit = async (e: React.MouseEvent<HTMLButtonElement> | React.FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (!username.trim() || !password || loading) return;
    setError('');
    setLoading(true);
    try {
      const res = await api.login(username.trim(), password);
      onSuccess(res.username || username.trim());
    } catch (err) {
      setError(errorMessage(err, 'Sign-in failed.'));
      setPassword('');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="dbkt-login-page">
      <div className="dbkt-login-main">
        <Card className="dbkt-login-card">
          <CardHeader>
            <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapMd' }} flexWrap={{ default: 'nowrap' }}>
              <Logo size={40} />
              <div>
                <CardTitle component="h1">drive-bucket</CardTitle>
                <Content component="small">Administrator sign in</Content>
              </div>
            </Flex>
          </CardHeader>
          <CardBody>
            {notice && !error && (
              <Alert variant="info" isInline isPlain title={notice} style={{ marginBottom: 16 }} />
            )}
            {error && <Alert variant="danger" isInline isPlain title={error} style={{ marginBottom: 16 }} />}
            <LoginForm
              usernameLabel="Username"
              usernameValue={username}
              onChangeUsername={(_e, v) => setUsername(v)}
              isValidUsername={!userMissing}
              passwordLabel="Password"
              passwordValue={password}
              onChangePassword={(_e, v) => setPassword(v)}
              isValidPassword={!passMissing}
              showHelperText={userMissing || passMissing}
              helperText="Username and password are required."
              onLoginButtonClick={handleSubmit}
              loginButtonLabel={loading ? 'Signing in…' : 'Log in'}
              isLoginButtonDisabled={loading}
            />
          </CardBody>
        </Card>
      </div>
      <LegalFooter />
    </div>
  );
};
