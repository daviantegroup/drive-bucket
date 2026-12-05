import React from 'react';

interface LogoProps {
  size?: number;
}

export const Logo: React.FC<LogoProps> = ({ size = 28 }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    aria-hidden="true"
  >
    <rect width="64" height="64" rx="14" fill="#0B192C" />
    <polygon points="32,11 52,22 32,33 12,22" fill="#73BCF7" />
    <polygon points="12,26 30,36 30,53 12,43" fill="#0066CC" />
    <polygon points="52,26 34,36 34,53 52,43" fill="#2B9AF3" />
  </svg>
);
