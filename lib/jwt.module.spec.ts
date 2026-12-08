import { describe, it, expect } from 'vitest';
import { Inject, Injectable, Module } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import jsonwebtoken from 'jsonwebtoken';
import {
  JwtModuleOptions,
  JwtOptionsFactory
} from './interfaces/jwt-module-options.interface.js';
import { JWT_MODULE_OPTIONS } from './jwt.constants.js';
import { JwtModule } from './jwt.module.js';
import { JwtService } from './jwt.service.js';

const SECRET = 'module_test_secret';
const CONFIG_TOKEN = 'CONFIG_TOKEN';

@Injectable()
class JwtConfigService implements JwtOptionsFactory {
  createJwtOptions(): JwtModuleOptions {
    return { secret: SECRET };
  }
}

@Module({
  providers: [JwtConfigService, { provide: CONFIG_TOKEN, useValue: SECRET }],
  exports: [JwtConfigService, CONFIG_TOKEN]
})
class ConfigModule {}

@Injectable()
class AuthService {
  constructor(@Inject(JwtService) readonly jwtService: JwtService) {}
}

@Module({ providers: [AuthService] })
class AuthModule {}

const compile = (imports: any[]) =>
  Test.createTestingModule({ imports }).compile();

const expectSignsWithSecret = (service: JwtService) => {
  const token = service.sign({ sub: '1' });
  expect(jsonwebtoken.verify(token, SECRET)).toMatchObject({ sub: '1' });
};

describe('JwtModule', () => {
  describe('register', () => {
    it('should provide JwtService with the given options', async () => {
      const module = await compile([JwtModule.register({ secret: SECRET })]);

      expectSignsWithSecret(module.get(JwtService));
      expect(module.get(JWT_MODULE_OPTIONS)).toEqual({ secret: SECRET });
    });

    it('should apply module level sign options', async () => {
      const module = await compile([
        JwtModule.register({ secret: SECRET, signOptions: { issuer: 'nest' } })
      ]);

      const token = module.get(JwtService).sign({ sub: '1' });
      expect(jsonwebtoken.decode(token)).toMatchObject({ iss: 'nest' });
    });

    it('should make JwtService available to other modules when global', async () => {
      const module = await compile([
        JwtModule.register({ secret: SECRET, global: true }),
        AuthModule
      ]);

      expectSignsWithSecret(module.get(AuthService).jwtService);
    });
  });

  describe('registerAsync', () => {
    it('should use useFactory', async () => {
      const module = await compile([
        JwtModule.registerAsync({ useFactory: () => ({ secret: SECRET }) })
      ]);

      expectSignsWithSecret(module.get(JwtService));
    });

    it('should use an async useFactory with injected dependencies', async () => {
      const module = await compile([
        JwtModule.registerAsync({
          imports: [ConfigModule],
          useFactory: async (secret: string) => ({ secret }),
          inject: [CONFIG_TOKEN]
        })
      ]);

      expectSignsWithSecret(module.get(JwtService));
    });

    it('should use useClass', async () => {
      const module = await compile([
        JwtModule.registerAsync({ useClass: JwtConfigService })
      ]);

      expectSignsWithSecret(module.get(JwtService));
    });

    it('should use useExisting', async () => {
      const module = await compile([
        JwtModule.registerAsync({
          imports: [ConfigModule],
          useExisting: JwtConfigService
        })
      ]);

      expectSignsWithSecret(module.get(JwtService));
    });

    it('should register extraProviders', async () => {
      const module = await compile([
        JwtModule.registerAsync({
          useFactory: () => ({ secret: SECRET }),
          extraProviders: [{ provide: 'EXTRA', useValue: 'extra' }]
        })
      ]);

      expect(module.get('EXTRA')).toBe('extra');
    });

    it('should make JwtService available to other modules when global', async () => {
      const module = await compile([
        JwtModule.registerAsync({
          global: true,
          useFactory: () => ({ secret: SECRET })
        }),
        AuthModule
      ]);

      expectSignsWithSecret(module.get(AuthService).jwtService);
    });
  });
});
