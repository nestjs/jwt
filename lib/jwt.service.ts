import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import jsonwebtoken from 'jsonwebtoken';
import type * as jwt from 'jsonwebtoken';
import {
  GetSecretKeyResult,
  JwtModuleOptions,
  JwtSecretRequestType,
  JwtSignOptions,
  JwtVerifyOptions
} from './interfaces/index.js';
import { JWT_MODULE_OPTIONS } from './jwt.constants.js';
import { WrongSecretProviderError } from './jwt.errors.js';

// Sign options that "jsonwebtoken" only accepts for an object payload
const OBJECT_PAYLOAD_SIGN_OPTIONS = [
  'expiresIn',
  'notBefore',
  'noTimestamp',
  'audience',
  'issuer',
  'subject',
  'jwtid'
] as const;

type ObjectPayloadSignOption = (typeof OBJECT_PAYLOAD_SIGN_OPTIONS)[number];

/**
 * @publicApi
 */
@Injectable()
export class JwtService {
  private readonly logger = new Logger('JwtService');

  constructor(
    @Optional()
    @Inject(JWT_MODULE_OPTIONS)
    private readonly options: JwtModuleOptions = {}
  ) {}

  sign(
    payload: string,
    options?: Omit<JwtSignOptions, ObjectPayloadSignOption>
  ): string;
  sign(payload: Buffer, options?: JwtSignOptions): string;
  sign<T extends object = any>(payload: T, options?: JwtSignOptions): string;
  sign(payload: string | Buffer | object, options?: JwtSignOptions): string {
    const signOptions = this.mergeJwtOptions(
      { ...options },
      'signOptions'
    ) as jwt.SignOptions;
    const secret = this.getSecretKey(
      payload,
      options,
      'privateKey',
      JwtSecretRequestType.SIGN
    );

    if (secret instanceof Promise) {
      secret.catch(() => {}); // suppress rejection from async provider
      this.logger.warn(
        'For async version of "secretOrKeyProvider", please use "signAsync".'
      );
      throw new WrongSecretProviderError();
    }

    const signOptKeys = this.getObjectPayloadSignOptKeys(signOptions);
    if (typeof payload === 'string' && signOptKeys.length > 0) {
      throw new Error(
        'Payload as string is not allowed with the following sign options: ' +
          signOptKeys.join(', ')
      );
    }

    return jsonwebtoken.sign(payload, secret, signOptions);
  }

  signAsync(
    payload: string,
    options?: Omit<JwtSignOptions, ObjectPayloadSignOption>
  ): Promise<string>;
  signAsync(payload: Buffer, options?: JwtSignOptions): Promise<string>;
  signAsync<T extends object = any>(
    payload: T,
    options?: JwtSignOptions
  ): Promise<string>;
  signAsync(
    payload: string | Buffer | object,
    options?: JwtSignOptions
  ): Promise<string> {
    const signOptions = this.mergeJwtOptions(
      { ...options },
      'signOptions'
    ) as jwt.SignOptions;
    const secret = this.getSecretKey(
      payload,
      options,
      'privateKey',
      JwtSecretRequestType.SIGN
    );

    const signOptKeys = this.getObjectPayloadSignOptKeys(signOptions);
    if (typeof payload === 'string' && signOptKeys.length > 0) {
      if (secret instanceof Promise) {
        secret.catch(() => {}); // suppress rejection from async provider
      }
      throw new Error(
        'Payload as string is not allowed with the following sign options: ' +
          signOptKeys.join(', ')
      );
    }

    return new Promise((resolve, reject) =>
      Promise.resolve()
        .then(() => secret)
        .then((scrt: GetSecretKeyResult) => {
          jsonwebtoken.sign(payload, scrt, signOptions, (err, encoded) =>
            err ? reject(err) : resolve(encoded)
          );
        })
        .catch(reject)
    );
  }

  verify<T = jwt.JwtPayload | string>(
    token: string,
    options: JwtVerifyOptions & { complete: true }
  ): Omit<jwt.Jwt, 'payload'> & { payload: T };
  verify<T extends object = any>(
    token: string,
    options?: JwtVerifyOptions & { complete?: false }
  ): T;
  verify<T extends object = any>(token: string, options?: JwtVerifyOptions): T;
  verify(token: string, options?: JwtVerifyOptions): any {
    const verifyOptions = this.mergeJwtOptions({ ...options }, 'verifyOptions');
    const secret = this.getSecretKey(
      token,
      options,
      'publicKey',
      JwtSecretRequestType.VERIFY
    );

    if (secret instanceof Promise) {
      secret.catch(() => {}); // suppress rejection from async provider
      this.logger.warn(
        'For async version of "secretOrKeyProvider", please use "verifyAsync".'
      );
      throw new WrongSecretProviderError();
    }

    return jsonwebtoken.verify(
      token,
      secret,
      verifyOptions as jwt.VerifyOptions
    );
  }

  verifyAsync<T = jwt.JwtPayload | string>(
    token: string,
    options: JwtVerifyOptions & { complete: true }
  ): Promise<Omit<jwt.Jwt, 'payload'> & { payload: T }>;
  verifyAsync<T extends object = any>(
    token: string,
    options?: JwtVerifyOptions & { complete?: false }
  ): Promise<T>;
  verifyAsync<T extends object = any>(
    token: string,
    options?: JwtVerifyOptions
  ): Promise<T>;
  verifyAsync(token: string, options?: JwtVerifyOptions): Promise<any> {
    const verifyOptions = this.mergeJwtOptions({ ...options }, 'verifyOptions');
    const secret = this.getSecretKey(
      token,
      options,
      'publicKey',
      JwtSecretRequestType.VERIFY
    );

    return new Promise((resolve, reject) =>
      Promise.resolve()
        .then(() => secret)
        .then((scrt: GetSecretKeyResult) => {
          jsonwebtoken.verify(
            token,
            scrt,
            verifyOptions as jwt.VerifyOptions,
            (err, decoded) => (err ? reject(err) : resolve(decoded))
          );
        })
        .catch(reject)
    );
  }

  decode<T = jwt.JwtPayload | string>(
    token: string,
    options: jwt.DecodeOptions & { complete: true }
  ): Omit<jwt.Jwt, 'payload'> & { payload: T };
  decode<T = any>(
    token: string,
    options?: jwt.DecodeOptions & { complete?: false }
  ): T;
  decode<T = any>(
    token: string,
    options?: jwt.DecodeOptions
  ): T;
  decode(
    token: string,
    options?: jwt.DecodeOptions
  ): any {
    return jsonwebtoken.decode(token, options) as any;
  }

  private getObjectPayloadSignOptKeys(signOptions: jwt.SignOptions): string[] {
    return Object.keys(signOptions).filter((k) =>
      OBJECT_PAYLOAD_SIGN_OPTIONS.includes(k as ObjectPayloadSignOption)
    );
  }

  private mergeJwtOptions(
    options: JwtVerifyOptions | JwtSignOptions,
    key: 'verifyOptions' | 'signOptions'
  ): jwt.VerifyOptions | jwt.SignOptions {
    delete options.secret;
    if (key === 'signOptions') {
      delete (options as JwtSignOptions).privateKey;
    } else {
      delete (options as JwtVerifyOptions).publicKey;
    }
    return options
      ? ({ ...(this.options[key] || {}), ...options } as jwt.VerifyOptions)
      : this.options[key];
  }

  private overrideSecretFromOptions(secret: GetSecretKeyResult) {
    if (this.options.secretOrPrivateKey) {
      this.logger.warn(
        `"secretOrPrivateKey" has been deprecated, please use the new explicit "secret" or use "secretOrKeyProvider" or "privateKey"/"publicKey" exclusively.`
      );
      secret = this.options.secretOrPrivateKey;
    }

    return secret;
  }

  private getSecretKey(
    token: string | object | Buffer,
    options: JwtVerifyOptions | JwtSignOptions,
    key: 'publicKey' | 'privateKey',
    secretRequestType: JwtSecretRequestType
  ): GetSecretKeyResult | Promise<GetSecretKeyResult> {
    const callLevelSecret =
      options?.secret ||
      (key === 'privateKey'
        ? (options as JwtSignOptions)?.privateKey
        : (options as JwtVerifyOptions)?.publicKey);
    if (!this.options.secretOrKeyProvider && callLevelSecret) {
      // A key passed to the call takes precedence over the module options,
      // including the deprecated "secretOrPrivateKey"
      return callLevelSecret;
    }
    const secret = this.options.secretOrKeyProvider
      ? this.options.secretOrKeyProvider(secretRequestType, token, options)
      : this.options.secret || this.options[key];

    return secret instanceof Promise
      ? secret.then((sec) => this.overrideSecretFromOptions(sec))
      : this.overrideSecretFromOptions(secret);
  }
}
