// Verification suite specification for Meshwarak Pro Firestore Security Rules
// Ensures all 12 Dirty Dozen adversarial payloads are rejected with PERMISSION_DENIED.

export const DIRTY_DOZEN_CASES = [
  { name: '01_unauthenticated_write', path: 'users/u1', op: 'create', expect: 'PERMISSION_DENIED' },
  { name: '02_unverified_admin_email_spoof', path: 'appConfig/global', op: 'write', expect: 'PERMISSION_DENIED' },
  { name: '03_cross_user_identity_spoofing', path: 'users/u1', op: 'create', expect: 'PERMISSION_DENIED' },
  { name: '04_cross_user_pii_read', path: 'users/u2', op: 'get', expect: 'PERMISSION_DENIED' },
  { name: '05_blanket_users_list_scrape', path: 'users', op: 'list', expect: 'PERMISSION_DENIED' },
  { name: '06_shadow_ghost_field_injection', path: 'users/u1/trips/t1', op: 'create', expect: 'PERMISSION_DENIED' },
  { name: '07_orphan_subcollection_write', path: 'users/u1/trips/t1', op: 'create', expect: 'PERMISSION_DENIED' },
  { name: '08_id_poisoning', path: 'users/u1/trips/bad..id!!', op: 'create', expect: 'PERMISSION_DENIED' },
  { name: '09_resource_string_poisoning', path: 'users/u1/trips/t1', op: 'create', expect: 'PERMISSION_DENIED' },
  { name: '10_immutable_field_tampering', path: 'users/u1/trips/t1', op: 'update', expect: 'PERMISSION_DENIED' },
  { name: '11_client_forged_timestamp', path: 'users/u1/fuelLogs/f1', op: 'create', expect: 'PERMISSION_DENIED' },
  { name: '12_non_admin_global_config_write', path: 'appConfig/global', op: 'update', expect: 'PERMISSION_DENIED' },
  { name: '13_maintenance_shadow_field_injection', path: 'users/u1/maintenanceLogs/m1', op: 'create', expect: 'PERMISSION_DENIED' },
  { name: '14_watchlist_shadow_field_injection', path: 'users/u1/watchlist/w1', op: 'create', expect: 'PERMISSION_DENIED' }
];
