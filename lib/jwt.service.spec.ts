import {
  vi,
  describe,
  it,
  expect,
  expectTypeOf,
  beforeEach,
  afterEach,
  beforeAll,
  type MockInstance
} from 'vitest';

import { Test } from '@nestjs/testing';
import {
  createPrivateKey,
  createPublicKey,
  createSecretKey,
  generateKeyPairSync,
  KeyObject
} from 'crypto';
import jsonwebtoken from 'jsonwebtoken';
import type * as jwt from 'jsonwebtoken';
import {
  JwtModuleOptions,
  JwtSecretRequestType
} from './interfaces/jwt-module-options.interface.js';
import { JwtModule } from './jwt.module.js';
import { JwtService } from './jwt.service.js';

const setup = async (config: JwtModuleOptions) => {
  const module = await Test.createTestingModule({
    imports: [JwtModule.register(config)]
  }).compile();

  return module.get<JwtService>(JwtService);
};

const config = {
  secretOrKeyProvider: (requestType: JwtSecretRequestType) =>
    requestType === JwtSecretRequestType.SIGN ? 'sign_secret' : 'verify_secret',
  secret: 'default_secret',
  publicKey: 'public_key',
  privateKey: 'private_key'
};

describe('JwtService', () => {
  let verifySpy: MockInstance;
  let signSpy: MockInstance;
  const getRandomString = () => `${Date.now()}`;

  beforeEach(() => {
    signSpy = vi
      .spyOn(jsonwebtoken, 'sign')
      .mockImplementation((token: string, secret, options, callback) => {
        const result = 'signed_' + token + '_by_' + (secret as string);
        return callback ? callback(null, result) : result;
      });

    verifySpy = vi
      .spyOn(jsonwebtoken, 'verify')
      .mockImplementation((token, secret, options, callback) => {
        const result = 'verified_' + token + '_by_' + (secret as string);
        return callback ? callback(null, result as any) : result;
      });
  });

  afterEach(() => {
    verifySpy.mockRestore();
    signSpy.mockRestore();
  });

  describe('should use config.secretOrKeyProvider', () => {
    let jwtService: JwtService;
    const testPayload: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup(config);
    });

    it('signing should use config.secretOrKeyProvider', () => {
      expect(jwtService.sign(testPayload)).toBe(
        `signed_${testPayload}_by_sign_secret`
      );
    });

    it('signing (async) should use config.secretOrKeyProvider', async () => {
      await expect(jwtService.signAsync(testPayload)).resolves.toBe(
        `signed_${testPayload}_by_sign_secret`
      );
    });

    it('verifying should use config.secretOrKeyProvider', async () => {
      expect(await jwtService.verify(testPayload)).toBe(
        `verified_${testPayload}_by_verify_secret`
      );
    });

    it('verifying (async) should use config.secretOrKeyProvider', async () => {
      await expect(jwtService.verifyAsync(testPayload)).resolves.toBe(
        `verified_${testPayload}_by_verify_secret`
      );
    });
  });

  describe('should reject when async config.secretOrKeyProvider rejects', () => {
    let jwtService: JwtService;
    const testPayload: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({
        ...config,
        secretOrKeyProvider: () => Promise.reject(new Error('no key'))
      });
    });

    it('signing (async) should reject', async () => {
      await expect(jwtService.signAsync(testPayload)).rejects.toThrow('no key');
    });

    it('verifying (async) should reject', async () => {
      await expect(jwtService.verifyAsync(testPayload)).rejects.toThrow(
        'no key'
      );
    });
  });

  describe('should use config.secret', () => {
    let jwtService: JwtService;
    const testPayload: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({ ...config, secretOrKeyProvider: undefined });
    });

    it('signing should use config.secret', () => {
      expect(jwtService.sign(testPayload)).toBe(
        `signed_${testPayload}_by_default_secret`
      );
    });

    it('signing (async) should use config.secret', async () => {
      await expect(jwtService.signAsync(testPayload)).resolves.toBe(
        `signed_${testPayload}_by_default_secret`
      );
    });

    it('verifying should use config.secret', async () => {
      expect(await jwtService.verify(testPayload)).toBe(
        `verified_${testPayload}_by_default_secret`
      );
    });

    it('verifying (async) should use config.secret', async () => {
      await expect(jwtService.verifyAsync(testPayload)).resolves.toBe(
        `verified_${testPayload}_by_default_secret`
      );
    });
  });

  describe('should use config.privateKey and config.publicKey', () => {
    let jwtService: JwtService;
    const testPayload: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({
        ...config,
        secretOrKeyProvider: undefined,
        secret: undefined
      });
    });

    it('signing should use config.privateKey', () => {
      expect(jwtService.sign(testPayload)).toBe(
        `signed_${testPayload}_by_private_key`
      );
    });

    it('signing (async) should use config.privateKey', async () => {
      await expect(jwtService.signAsync(testPayload)).resolves.toBe(
        `signed_${testPayload}_by_private_key`
      );
    });

    it('verifying should use config.publicKey', async () => {
      expect(await jwtService.verify(testPayload)).toBe(
        `verified_${testPayload}_by_public_key`
      );
    });

    it('verifying (async) should use config.publicKey', async () => {
      await expect(jwtService.verifyAsync(testPayload)).resolves.toBe(
        `verified_${testPayload}_by_public_key`
      );
    });
  });

  describe('should allow KeyObject for privateKey and publicKey', () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    const privKeyAsObject: KeyObject = createPrivateKey(privateKey);
    const pubKeyAsObject: KeyObject = createPublicKey(publicKey);
    const testPayload = { foo: 'bar' };

    let jwtService: JwtService;

    beforeEach(async () => {
      jwtService = await setup({
        privateKey: privKeyAsObject,
        publicKey: pubKeyAsObject,
        signOptions: { algorithm: 'RS256' }
      });
      verifySpy.mockRestore();
      signSpy.mockRestore();
    });

    it('verifying should work', () => {
      const token = jwtService.sign(testPayload);

      expect(jwtService.verify(token)).toHaveProperty('foo', 'bar');
    });

    it('verifying (async) should work', async () => {
      const token = jwtService.sign(testPayload);

      await expect(jwtService.verifyAsync(token)).resolves.toHaveProperty(
        'foo',
        'bar'
      );
    });
  });

  describe('should allow KeyObject for secret, privateKey and publicKey in options', () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    const privKeyAsObject: KeyObject = createPrivateKey(privateKey);
    const pubKeyAsObject: KeyObject = createPublicKey(publicKey);
    const secretAsObject: KeyObject = createSecretKey(
      Buffer.from('the secret key')
    );
    const testPayload = { foo: 'bar' };

    let jwtService: JwtService;

    beforeEach(async () => {
      jwtService = await setup({});
      verifySpy.mockRestore();
      signSpy.mockRestore();
    });

    it('verifying should work with privateKey and publicKey', () => {
      const token = jwtService.sign(testPayload, {
        privateKey: privKeyAsObject,
        algorithm: 'RS256'
      });

      expect(
        jwtService.verify(token, { publicKey: pubKeyAsObject })
      ).toHaveProperty('foo', 'bar');
    });

    it('verifying (async) should work with secret', async () => {
      const token = await jwtService.signAsync(testPayload, {
        secret: secretAsObject
      });

      await expect(
        jwtService.verifyAsync(token, { secret: secretAsObject })
      ).resolves.toHaveProperty('foo', 'bar');
    });
  });

  describe('should use config.secretOrPrivateKey but warn about deprecation', () => {
    let jwtService: JwtService;
    let consoleWarnSpy: MockInstance;
    const testPayload: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({
        ...config,
        secretOrPrivateKey: 'deprecated_key'
      });
      consoleWarnSpy = vi.spyOn(jwtService['logger'], 'warn');
    });

    it('signing should use deprecated secretOrPrivateKey', () => {
      expect(jwtService.sign(testPayload)).toBe(
        `signed_${testPayload}_by_deprecated_key`
      );
      expect(consoleWarnSpy).toHaveBeenCalledTimes(1);
    });

    it('signing (async) should use deprecated secretOrPrivateKey', async () => {
      await expect(jwtService.signAsync(testPayload)).resolves.toBe(
        `signed_${testPayload}_by_deprecated_key`
      );
      expect(consoleWarnSpy).toHaveBeenCalledTimes(1);
    });

    it('verifying should use deprecated secretOrPrivateKey', async () => {
      expect(await jwtService.verify(testPayload)).toBe(
        `verified_${testPayload}_by_deprecated_key`
      );
      expect(consoleWarnSpy).toHaveBeenCalledTimes(1);
    });

    it('verifying (async) should use deprecated secretOrPrivateKey', async () => {
      await expect(jwtService.verifyAsync(testPayload)).resolves.toBe(
        `verified_${testPayload}_by_deprecated_key`
      );
      expect(consoleWarnSpy).toHaveBeenCalledTimes(1);
    });

    afterEach(() => {
      consoleWarnSpy.mockClear();
    });
  });

  describe('should prefer call-level keys over deprecated secretOrPrivateKey', () => {
    let jwtService: JwtService;
    const testPayload: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({ secretOrPrivateKey: 'deprecated_key' });
    });

    it('signing should use secret from options', () => {
      expect(jwtService.sign(testPayload, { secret: 'custom_secret' })).toBe(
        `signed_${testPayload}_by_custom_secret`
      );
    });

    it('signing (async) should use privateKey from options', async () => {
      await expect(
        jwtService.signAsync(testPayload, { privateKey: 'custom_private' })
      ).resolves.toBe(`signed_${testPayload}_by_custom_private`);
    });

    it('verifying should use publicKey from options', () => {
      expect(
        jwtService.verify(testPayload, { publicKey: 'custom_public' })
      ).toBe(`verified_${testPayload}_by_custom_public`);
    });

    it('verifying (async) should use secret from options', async () => {
      await expect(
        jwtService.verifyAsync(testPayload, { secret: 'custom_secret' })
      ).resolves.toBe(`verified_${testPayload}_by_custom_secret`);
    });

    it('should still use secretOrPrivateKey without call-level keys', () => {
      expect(jwtService.sign(testPayload)).toBe(
        `signed_${testPayload}_by_deprecated_key`
      );
    });
  });

  describe('should allow buffers for secrets', () => {
    let jwtService: JwtService;
    let secretB64: Buffer;
    const testPayload = { foo: 'bar' };

    beforeEach(async () => {
      secretB64 = Buffer.from('ThisIsARandomSecret', 'base64');
      jwtService = await setup({ secret: secretB64 });
      verifySpy.mockRestore();
      signSpy.mockRestore();
    });

    it('verifying should use base64 buffer key', () => {
      const token = jsonwebtoken.sign(testPayload, secretB64);

      expect(jwtService.verify(token)).toHaveProperty('foo', 'bar');
    });

    it('verifying (async) should use base64 buffer key', async () => {
      const token = jsonwebtoken.sign(testPayload, secretB64);

      await expect(jwtService.verifyAsync(token)).resolves.toHaveProperty(
        'foo',
        'bar'
      );
    });
  });

  describe('should allow KeyObject for secret', () => {
    const secretB64: KeyObject = createSecretKey(
      Buffer.from('ThisIsARandomSecret', 'base64')
    );
    const testPayload = { foo: 'bar' };

    let jwtService: JwtService;

    beforeEach(async () => {
      jwtService = await setup({ secret: secretB64 });
      verifySpy.mockRestore();
      signSpy.mockRestore();
    });

    it('verifying should use base64 buffer key', () => {
      const token = jsonwebtoken.sign(testPayload, secretB64);

      expect(jwtService.verify(token)).toHaveProperty('foo', 'bar');
    });

    it('verifying (async) should use base64 buffer key', async () => {
      const token = jsonwebtoken.sign(testPayload, secretB64);

      await expect(jwtService.verifyAsync(token)).resolves.toHaveProperty(
        'foo',
        'bar'
      );
    });
  });

  describe('should use secret key from options', () => {
    let jwtService: JwtService;
    const testPayload: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({ ...config, secretOrKeyProvider: undefined });
    });

    const secret = 'custom_secret';

    it('signing should use secret key from options', () => {
      expect(jwtService.sign(testPayload, { secret })).toBe(
        `signed_${testPayload}_by_custom_secret`
      );
    });

    it('signing (async) should use secret key from options', async () => {
      await expect(jwtService.signAsync(testPayload, { secret })).resolves.toBe(
        `signed_${testPayload}_by_custom_secret`
      );
    });

    it('verifying should use secret key from options', async () => {
      expect(await jwtService.verify(testPayload, { secret })).toBe(
        `verified_${testPayload}_by_custom_secret`
      );
    });

    it('verifying (async) should use secret key from options', async () => {
      await expect(
        jwtService.verifyAsync(testPayload, { secret })
      ).resolves.toBe(`verified_${testPayload}_by_custom_secret`);
    });
  });

  describe('should use private/public key from options', () => {
    let jwtService: JwtService;
    const testPayload: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({
        ...config,
        secretOrKeyProvider: undefined,
        secret: undefined
      });
    });

    const privateKey = 'customPrivateKey';
    const publicKey = 'customPublicKey';

    it('signing should use private key from options', () => {
      expect(jwtService.sign(testPayload, { privateKey })).toBe(
        `signed_${testPayload}_by_customPrivateKey`
      );
    });

    it('signing (async) should use private key from options', async () => {
      await expect(
        jwtService.signAsync(testPayload, { privateKey })
      ).resolves.toBe(`signed_${testPayload}_by_customPrivateKey`);
    });

    it('verifying should use public key from options', async () => {
      expect(await jwtService.verify(testPayload, { publicKey })).toBe(
        `verified_${testPayload}_by_customPublicKey`
      );
    });

    it('verifying (async) should use public key from options', async () => {
      await expect(
        jwtService.verifyAsync(testPayload, { publicKey })
      ).resolves.toBe(`verified_${testPayload}_by_customPublicKey`);
    });
  });

  describe('should prioritize private/public key from options over config.secret', () => {
    let jwtService: JwtService;
    const testPayload: string = getRandomString();
    const privateKey = 'customPrivateKey';
    const publicKey = 'customPublicKey';

    beforeAll(async () => {
      jwtService = await setup({
        secret: 'default_secret'
      });
    });

    it('signing prioritizes options.privateKey over config.secret', () => {
      expect(jwtService.sign(testPayload, { privateKey })).toBe(
        `signed_${testPayload}_by_customPrivateKey`
      );
    });

    it('signing (async) prioritizes options.privateKey over config.secret', async () => {
      await expect(
        jwtService.signAsync(testPayload, { privateKey })
      ).resolves.toBe(`signed_${testPayload}_by_customPrivateKey`);
    });

    it('verifying prioritizes options.publicKey over config.secret', () => {
      expect(jwtService.verify(testPayload, { publicKey })).toBe(
        `verified_${testPayload}_by_customPublicKey`
      );
    });

    it('verifying (async) prioritizes options.publicKey over config.secret', async () => {
      await expect(
        jwtService.verifyAsync(testPayload, { publicKey })
      ).resolves.toBe(`verified_${testPayload}_by_customPublicKey`);
    });
  });

  describe('should not use invalid sign options', () => {
    let jwtService: JwtService;
    const testPayloadStr: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({ secretOrKeyProvider: undefined });
    });

    it('should not "sign" expect errors with a "payload" string and "secret"', () => {
      // @ts-expect-no-error
      expect(() => jwtService.sign(testPayloadStr, { secret: 'secret' }));
    });

    it('should not "signAsync" expect errors with a "payload" string and "privateKey"', () => {
      // @ts-expect-no-error
      expect(() =>
        jwtService.signAsync(testPayloadStr, { privateKey: 'privateKey' })
      );
    });
  });

  describe('should use invalid sign options', () => {
    const signOptions: jwt.SignOptions = { expiresIn: '1d' };

    let jwtService: JwtService;
    const testPayloadStr: string = getRandomString();
    const testPayloadObj: object = {};

    beforeAll(async () => {
      jwtService = await setup({ signOptions, secretOrKeyProvider: undefined });
    });

    it('should "sign" expect errors with a "payload" string with "expiresIn"', () => {
      expect(() =>
        // @ts-expect-error
        jwtService.sign(testPayloadStr, { expiresIn: 60 })
      ).toThrow(
        'Payload as string is not allowed with the following sign options: expiresIn'
      );
    });

    it('should "signAsync" expect errors with a "payload" string with "notBefore"', () => {
      expect(() =>
        // @ts-expect-error
        jwtService.signAsync(testPayloadStr, { notBefore: 60 })
      ).toThrow(
        'Payload as string is not allowed with the following sign options: expiresIn, notBefore'
      );
    });

    it('should not "sign" expect errors with a "payload" object with "notBefore" ', () => {
      // @ts-expect-no-error
      expect(() => jwtService.sign(testPayloadObj, { notBefore: 60 }));
    });

    it('should not "signAsync" expect errors with a "payload" object with "notBefore" ', () => {
      // @ts-expect-no-error
      expect(() => jwtService.signAsync(testPayloadObj, { notBefore: 60 }));
    });

    it('should "sign" expect errors using "payload" string with already defined invalid sign options', () => {
      expect(() => jwtService.sign(testPayloadStr)).toThrow(
        'Payload as string is not allowed with the following sign options: expiresIn'
      );
    });

    it('should "signAsync" expect errors using "payload" string with already defined invalid sign options', () => {
      expect(() => jwtService.signAsync(testPayloadStr)).toThrow(
        'Payload as string is not allowed with the following sign options: expiresIn'
      );
    });
  });

  describe('should allow sign options that are valid for a string payload', () => {
    let jwtService: JwtService;
    const testPayloadStr: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({
        secret: 'secret',
        signOptions: { algorithm: 'HS512', keyid: 'key-1' }
      });
    });

    it('should "sign" a "payload" string with "algorithm" and "keyid" sign options', () => {
      expect(jwtService.sign(testPayloadStr)).toBe(
        `signed_${testPayloadStr}_by_secret`
      );
    });

    it('should "sign" a "payload" string with an "algorithm" sign option', () => {
      expect(jwtService.sign(testPayloadStr, { algorithm: 'HS256' })).toBe(
        `signed_${testPayloadStr}_by_secret`
      );
    });

    it('should "signAsync" a "payload" string with "algorithm" and "keyid" sign options', async () => {
      await expect(jwtService.signAsync(testPayloadStr)).resolves.toBe(
        `signed_${testPayloadStr}_by_secret`
      );
    });
  });

  describe('should not leave async config.secretOrKeyProvider rejection unhandled', () => {
    let jwtService: JwtService;
    const testPayloadStr: string = getRandomString();

    beforeAll(async () => {
      jwtService = await setup({
        secretOrKeyProvider: () => Promise.reject(new Error('no key'))
      });
    });

    it('should "signAsync" expect errors with a "payload" string with "expiresIn"', async () => {
      const onUnhandledRejection = vi.fn();
      process.on('unhandledRejection', onUnhandledRejection);
      try {
        expect(() =>
          // @ts-expect-error
          jwtService.signAsync(testPayloadStr, { expiresIn: 60 })
        ).toThrow(
          'Payload as string is not allowed with the following sign options: expiresIn'
        );
        await new Promise((resolve) => setTimeout(resolve, 0));
        expect(onUnhandledRejection).not.toHaveBeenCalled();
      } finally {
        process.off('unhandledRejection', onUnhandledRejection);
      }
    });
  });

  describe('should properly handle generic types', () => {
    let jwtService: JwtService;

    // Define an interface for type safety testing
    interface UserPayload {
      id: number;
      username: string;
      roles: string[];
    }

    beforeAll(async () => {
      jwtService = await setup({ secretOrKeyProvider: undefined });
    });

    it('should sign with correct interface implementation', () => {
      const validPayload: UserPayload = {
        id: 1,
        username: 'testuser',
        roles: ['user', 'admin']
      };

      // This should pass type checking
      const token = jwtService.sign<UserPayload>(validPayload);
      expect(token).toBeDefined();
    });

    it('should fail type checking with incorrect interface implementation', () => {
      const invalidPayload = {
        id: 1,
        // Missing username property
        roles: ['user']
      };

      // @ts-expect-error as the username property is not defined in the payload
      jwtService.sign<UserPayload>(invalidPayload);
    });

    it('should signAsync with correct interface implementation', async () => {
      const validPayload: UserPayload = {
        id: 1,
        username: 'testuser',
        roles: ['user', 'admin']
      };

      const token = await jwtService.signAsync<UserPayload>(validPayload);
      expect(token).toBeDefined();
    });

    it('should fail type checking with incorrect interface implementation for signAsync', async () => {
      const invalidPayload = {
        id: 1,
        // Missing username property
        roles: ['user']
      };

      // @ts-expect-error as the username property is not defined in the payload
      await jwtService.signAsync<UserPayload>(invalidPayload);
    });
  });

  describe('verify with complete option', () => {
    let jwtService: JwtService;
    let validToken: string;

    interface UserPayload {
      id: number;
      username: string;
    }

    beforeEach(() => {
      verifySpy.mockRestore();
    });

    beforeAll(async () => {
      jwtService = await setup({ secret: 'default_secret' });
      validToken = jsonwebtoken.sign(
        { id: 101, username: 'john_doe' },
        'default_secret'
      );
    });

    it('should return header, payload and signature when complete: true', async () => {
      const verified = jwtService.verify(validToken, { complete: true });
      expect(verified.header.alg).toBe('HS256');
      expect(verified.signature).toEqual(expect.any(String));
      expect(verified.payload).toMatchObject({ id: 101 });
      expect(verified.payload.username).toBe('john_doe');

      const verifiedAsync = await jwtService.verifyAsync(validToken, {
        complete: true
      });
      expect(verifiedAsync.header.alg).toBe('HS256');
      expect(verifiedAsync.payload).toMatchObject({ id: 101 });
    });

    it('should type the result as a complete token when complete: true', () => {
      expectTypeOf(
        jwtService.verify(validToken, { complete: true })
      ).toEqualTypeOf<Omit<jwt.Jwt, 'payload'> & { payload: any }>();
      expectTypeOf(
        jwtService.verify(validToken, { complete: true }).header
      ).toEqualTypeOf<jwt.JwtHeader>();
      expectTypeOf(
        jwtService.verify(validToken, { complete: true }).signature
      ).toEqualTypeOf<string>();
      expectTypeOf(
        jwtService.verify(validToken, { complete: true }).payload
      ).toBeAny();
      expectTypeOf(
        jwtService.verifyAsync(validToken, { complete: true })
      ).toEqualTypeOf<Promise<Omit<jwt.Jwt, 'payload'> & { payload: any }>>();
      expectTypeOf(
        jwtService.verify<UserPayload>(validToken, { complete: true })
      ).toEqualTypeOf<Omit<jwt.Jwt, 'payload'> & { payload: UserPayload }>();
      expectTypeOf(
        jwtService.verifyAsync<UserPayload>(validToken, { complete: true })
      ).toEqualTypeOf<
        Promise<Omit<jwt.Jwt, 'payload'> & { payload: UserPayload }>
      >();
    });

    it('should keep the payload type without complete: true', () => {
      expectTypeOf(
        jwtService.verify<UserPayload>(validToken)
      ).toEqualTypeOf<UserPayload>();
      expectTypeOf(
        jwtService.verifyAsync<UserPayload>(validToken)
      ).toEqualTypeOf<Promise<UserPayload>>();
      expectTypeOf(jwtService.verify(validToken)).toBeAny();
    });
  });

  describe('decode', () => {
    let jwtService: JwtService;
    let validToken: string;

    interface UserPayload {
      id: number;
      username: string;
    }

    beforeAll(async () => {
      jwtService = await setup(config);
      validToken = jsonwebtoken.sign(
        { id: 101, username: 'john_doe' },
        'default_secret'
      );
    });

    it('should decode token payload without complete option', () => {
      const decoded = jwtService.decode<UserPayload>(validToken);
      expect(decoded).not.toBeNull();
      expect(decoded.id).toBe(101);
      expect(decoded.username).toBe('john_doe');

      expectTypeOf(
        jwtService.decode<UserPayload>(validToken)
      ).toEqualTypeOf<UserPayload>();
      expectTypeOf(jwtService.decode(validToken)).toBeAny();
    });

    it('should return complete decoded object with header, payload, and signature when complete: true', () => {
      const decoded = jwtService.decode(validToken, { complete: true });
      expect(decoded).not.toBeNull();
      expect(decoded.header.alg).toBe('HS256');
      expect(decoded.signature).toEqual(expect.any(String));
      expect((decoded.payload as UserPayload).username).toBe('john_doe');

      expectTypeOf(
        jwtService.decode(validToken, { complete: true })
      ).toEqualTypeOf<
        Omit<jwt.Jwt, 'payload'> & { payload: jwt.JwtPayload | string }
      >();
      expectTypeOf(
        jwtService.decode<UserPayload>(validToken, { complete: true })
      ).toEqualTypeOf<Omit<jwt.Jwt, 'payload'> & { payload: UserPayload }>();
    });

    it('should return null when decoding invalid or malformed token', () => {
      const decoded = jwtService.decode('invalid.token.here');
      expect(decoded).toBeNull();
    });

    it('should pass options properly when provided to decode', () => {
      const decodeSpy = vi.spyOn(jsonwebtoken, 'decode');
      jwtService.decode(validToken, { json: true });
      expect(decodeSpy).toHaveBeenCalledWith(validToken, { json: true });
      decodeSpy.mockRestore();
    });
  });
});
