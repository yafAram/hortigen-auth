/** Estados de ciclo de vida admitidos por identity.Users en SQL Server. */
export const USER_STATUSES = [
  'PENDING',
  'PASSWORD_CONFIGURED',
  'MFA_ENROLLMENT_REQUIRED',
  'MFA_VERIFIED',
  'ACTIVE',
  'SUSPENDED',
  'DISABLED'
] as const;

export type UserStatus = (typeof USER_STATUSES)[number];
