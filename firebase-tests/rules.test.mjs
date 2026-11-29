import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import {
  assertFails,
  initializeTestEnvironment,
} from '@firebase/rules-unit-testing';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  setDoc,
  updateDoc,
} from 'firebase/firestore';
import {
  getBytes,
  listAll,
  ref,
  uploadString,
} from 'firebase/storage';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const PROJECT_ID = 'cybershieldai-be982';

let testEnv;

before(async () => {
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      host: '127.0.0.1',
      port: 8080,
      rules: fs.readFileSync(path.join(ROOT_DIR, 'firestore.rules'), 'utf8'),
    },
    storage: {
      host: '127.0.0.1',
      port: 9199,
      rules: fs.readFileSync(path.join(ROOT_DIR, 'storage.rules'), 'utf8'),
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

describe('Firestore deny-all security rules', () => {
  beforeEach(async () => {
    await testEnv.clearFirestore();
    await testEnv.withSecurityRulesDisabled(async (ctx) => {
      const db = ctx.firestore();
      await setDoc(doc(db, 'users', 'user-1'), { role: 'user' });
      await setDoc(doc(db, 'notifications/user-1/inbox', 'msg-1'), {
        title: 'Test',
      });
    });
  });

  it('denies unauthenticated read', async () => {
    const db = testEnv.unauthenticatedContext().firestore();
    await assertFails(getDoc(doc(db, 'users', 'user-1')));
  });

  it('denies unauthenticated list', async () => {
    const db = testEnv.unauthenticatedContext().firestore();
    await assertFails(getDocs(collection(db, 'users')));
  });

  it('denies unauthenticated create', async () => {
    const db = testEnv.unauthenticatedContext().firestore();
    await assertFails(setDoc(doc(db, 'users', 'user-2'), { role: 'user' }));
  });

  it('denies unauthenticated update', async () => {
    const db = testEnv.unauthenticatedContext().firestore();
    await assertFails(updateDoc(doc(db, 'users', 'user-1'), { role: 'admin' }));
  });

  it('denies unauthenticated delete', async () => {
    const db = testEnv.unauthenticatedContext().firestore();
    await assertFails(deleteDoc(doc(db, 'users', 'user-1')));
  });

  it('denies authenticated read', async () => {
    const db = testEnv.authenticatedContext('user-1').firestore();
    await assertFails(getDoc(doc(db, 'users', 'user-1')));
    await assertFails(getDoc(doc(db, 'notifications/user-1/inbox', 'msg-1')));
  });

  it('denies authenticated list', async () => {
    const db = testEnv.authenticatedContext('user-1').firestore();
    await assertFails(getDocs(collection(db, 'notifications/user-1/inbox')));
  });

  it('denies authenticated create', async () => {
    const db = testEnv.authenticatedContext('user-1').firestore();
    await assertFails(setDoc(doc(db, 'users', 'user-1'), { role: 'admin' }));
  });

  it('denies authenticated update', async () => {
    const db = testEnv.authenticatedContext('user-1').firestore();
    await assertFails(updateDoc(doc(db, 'users', 'user-1'), { role: 'admin' }));
  });

  it('denies authenticated delete', async () => {
    const db = testEnv.authenticatedContext('user-1').firestore();
    await assertFails(deleteDoc(doc(db, 'users', 'user-1')));
  });
});

describe('Firebase Storage deny-all security rules', () => {
  beforeEach(async () => {
    await testEnv.clearStorage();
    await testEnv.withSecurityRulesDisabled(async (ctx) => {
      const storage = ctx.storage();
      await uploadString(ref(storage, 'uploads/user-1/sample.txt'), 'hello');
    });
  });

  it('denies unauthenticated upload', async () => {
    const storage = testEnv.unauthenticatedContext().storage();
    await assertFails(
      uploadString(ref(storage, 'uploads/user-1/new.txt'), 'unauth'),
    );
  });

  it('denies unauthenticated download', async () => {
    const storage = testEnv.unauthenticatedContext().storage();
    await assertFails(getBytes(ref(storage, 'uploads/user-1/sample.txt')));
  });

  it('denies unauthenticated listing', async () => {
    const storage = testEnv.unauthenticatedContext().storage();
    await assertFails(listAll(ref(storage, 'uploads/user-1')));
  });

  it('denies authenticated upload', async () => {
    const storage = testEnv.authenticatedContext('user-1').storage();
    await assertFails(
      uploadString(ref(storage, 'uploads/user-1/new.txt'), 'auth'),
    );
  });

  it('denies authenticated download', async () => {
    const storage = testEnv.authenticatedContext('user-1').storage();
    await assertFails(getBytes(ref(storage, 'uploads/user-1/sample.txt')));
  });

  it('denies authenticated listing', async () => {
    const storage = testEnv.authenticatedContext('user-1').storage();
    await assertFails(listAll(ref(storage, 'uploads/user-1')));
  });
});

assert.ok(true);
