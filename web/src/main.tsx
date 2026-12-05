import React from 'react';
import ReactDOM from 'react-dom/client';
// PatternFly base: design tokens, fonts, and reset. Each PatternFly React component
// imports its own stylesheet, so the full patternfly.css bundle is not needed.
import '@patternfly/react-core/dist/styles/base.css';
import '@patternfly/patternfly/patternfly-charts.css';
import './styles.css';
import { App } from './App';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
