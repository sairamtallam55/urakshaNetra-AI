/**
 * SurakshaNetra AI — Admin Provisioning Helper
 *
 * Usage:
 *   ADMIN_EMAIL=admin@example.com node scripts/create-admin.js
 *
 * With Firebase Firestore + Google Auth, administrators are granted via:
 *   1. The bootstrap verified email in firestore.rules, OR
 *   2. Adding a document to the `admins/{uid}` collection in Firebase Console
 *      with fields: { uid, email, grantedAt (timestamp) }.
 *
 * Never commit real credentials or private keys to this repository.
 */

const email = process.env.ADMIN_EMAIL;
if (!email) {
  console.error('Error: Set ADMIN_EMAIL in your environment before running create-admin.js.');
  process.exit(1);
}

console.log('=== SurakshaNetra AI Admin Setup ===');
console.log(`Target Admin Email: ${email}`);
console.log('');
console.log('Steps to authorize this administrator in Firebase:');
console.log('1. Have the user sign in once via Google Sign-In in SurakshaNetra AI.');
console.log('2. Copy their Firebase Authentication UID from the Firebase Console.');
console.log('3. Create document /admins/<UID> in Firestore containing:');
console.log(
  JSON.stringify(
    {
      uid: '<UID>',
      email,
      grantedAt: '<Firestore server timestamp>',
    },
    null,
    2
  )
);
console.log('4. Update firestore.rules if changing the bootstrap email and redeploy rules.');
