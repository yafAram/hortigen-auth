import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { BootstrapRootAdminUseCase } from '../../modules/identity/application/use-cases/bootstrap-root-admin.use-case.js';
import type { PasswordHasherPort } from '../../modules/identity/application/ports/password-hasher.port.js';
import type {
  RootAdminBootstrapPort,
  BootstrapRootAdminData,
} from '../../modules/identity/application/ports/root-admin-bootstrap.port.js';
import { InvalidUserDataError } from '../../modules/identity/domain/identity.errors.js';

/**
 * Spy de PasswordHasherPort para auditar llamadas, entradas y simular fallos.
 */
class SpyPasswordHasher implements PasswordHasherPort {
  public hashCalls: string[] = [];
  public failWith: Error | null = null;

  public async hash(plainText: string): Promise<string> {
    this.hashCalls.push(plainText);
    if (this.failWith) {
      throw this.failWith;
    }
    return `argon2id:hashed(${plainText.length}chars)`;
  }

  public async verify(hash: string, plainText: string): Promise<boolean> {
    return hash === `argon2id:hashed(${plainText.length}chars)`;
  }

  public needsRehash(): boolean {
    return false;
  }
}

/**
 * Spy de RootAdminBootstrapPort para auditar persistencia y simular errores de BD.
 */
class SpyBootstrapPort implements RootAdminBootstrapPort {
  public saved: BootstrapRootAdminData | null = null;
  public callsCount = 0;
  public failWith: Error | null = null;

  public async bootstrap(data: BootstrapRootAdminData): Promise<void> {
    this.callsCount += 1;
    if (this.failWith) {
      throw this.failWith;
    }
    this.saved = data;
  }
}

describe('BootstrapRootAdminUseCase', () => {
  test('flujo exitoso: crea usuario root, normaliza correo, hashea contraseña y exige MFA', async (t) => {
    const hasher = new SpyPasswordHasher();
    const repository = new SpyBootstrapPort();
    const useCase = new BootstrapRootAdminUseCase(hasher, repository);

    const input = {
      email: 'Root@Hortigen.local',
      displayName: 'Root Administrator',
      password: 'Correct-Horse-Battery-2026',
    };

    t.diagnostic(`[1/4] Ejecutando caso de uso con email="${input.email}" y displayName="${input.displayName}"`);
    const result = await useCase.execute(input);

    await t.test('retorna el estado inicial MFA_ENROLLMENT_REQUIRED y conserva el email', () => {
      t.diagnostic(`[2/4] Resultado recibido -> status="${result.status}", email="${result.email}"`);
      assert.equal(result.email, 'Root@Hortigen.local');
      assert.equal(result.status, 'MFA_ENROLLMENT_REQUIRED');
    });

    await t.test('invoca el hasher una sola vez y no guarda la contraseña en texto plano', () => {
      t.diagnostic(`[3/4] Llamadas al hasher=${hasher.hashCalls.length} | Hash guardado="${repository.saved?.passwordHash}"`);
      assert.equal(hasher.hashCalls.length, 1);
      assert.equal(hasher.hashCalls[0], input.password);
      assert.match(repository.saved?.passwordHash ?? '', /^argon2id:/);
      assert.notEqual(repository.saved?.passwordHash, input.password);
    });

    await t.test('persiste una sola vez con el correo normalizado en minúsculas', () => {
      t.diagnostic(
        `[4/4] Llamadas al repositorio=${repository.callsCount} | normalizedEmail="${repository.saved?.normalizedEmail}"`,
      );
      assert.equal(repository.callsCount, 1);
      assert.equal(repository.saved?.normalizedEmail, 'root@hortigen.local');
    });
  });

  test('valor límite: acepta una contraseña de exactamente 12 caracteres', async (t) => {
    const hasher = new SpyPasswordHasher();
    const repository = new SpyBootstrapPort();
    const useCase = new BootstrapRootAdminUseCase(hasher, repository);

    const boundaryPassword = 'A'.repeat(12);
    t.diagnostic(`Probando contraseña en límite exacto (${boundaryPassword.length} caracteres)`);

    const result = await useCase.execute({
      email: 'admin@hortigen.local',
      displayName: 'Root Admin',
      password: boundaryPassword,
    });

    assert.equal(result.status, 'MFA_ENROLLMENT_REQUIRED');
    assert.equal(repository.callsCount, 1);
    t.diagnostic('Contraseña de 12 caracteres aceptada y persistida correctamente.');
  });

  describe('validaciones de entrada (debe fallar sin tocar hasher ni repositorio)', () => {
    const invalidCases = [
      {
        name: 'contraseña de 11 caracteres (justo debajo del mínimo)',
        input: { email: 'root@example.com', displayName: 'Root Admin', password: 'A'.repeat(11) },
      },
      {
        name: 'contraseña vacía',
        input: { email: 'root@example.com', displayName: 'Root Admin', password: '' },
      },
      {
        name: 'correo sin formato válido',
        input: { email: 'correo-invalido', displayName: 'Root Admin', password: 'Correct-Horse-Battery-2026' },
      },
      {
        name: 'correo vacío',
        input: { email: '   ', displayName: 'Root Admin', password: 'Correct-Horse-Battery-2026' },
      },
      {
        name: 'displayName vacío o solo espacios',
        input: { email: 'root@example.com', displayName: '   ', password: 'Correct-Horse-Battery-2026' },
      },
    ];

    for (const testCase of invalidCases) {
      test(`rechaza: ${testCase.name}`, async (t) => {
        const hasher = new SpyPasswordHasher();
        const repository = new SpyBootstrapPort();
        const useCase = new BootstrapRootAdminUseCase(hasher, repository);

        t.diagnostic(`Validando rechazo para caso: "${testCase.name}"`);

        await assert.rejects(
          () => useCase.execute(testCase.input),
          InvalidUserDataError,
          `Se esperaba InvalidUserDataError para: ${testCase.name}`,
        );

        assert.equal(hasher.hashCalls.length, 0, 'No debe invocar el hasher cuando los datos son inválidos');
        assert.equal(repository.callsCount, 0, 'No debe invocar el repositorio cuando los datos son inválidos');
        t.diagnostic('Verificado: rechazado con InvalidUserDataError y 0 llamadas a dependencias.');
      });
    }
  });

  describe('propagación de errores de infraestructura', () => {
    test('si el hasher falla, propaga el error y no intenta persistir en el repositorio', async (t) => {
      const hasher = new SpyPasswordHasher();
      const repository = new SpyBootstrapPort();
      hasher.failWith = new Error('Argon2 memory allocation failed');

      const useCase = new BootstrapRootAdminUseCase(hasher, repository);
      t.diagnostic('Simulando fallo en PasswordHasherPort.hash()...');

      await assert.rejects(
        () =>
          useCase.execute({
            email: 'root@hortigen.local',
            displayName: 'Root Admin',
            password: 'Correct-Horse-Battery-2026',
          }),
        /Argon2 memory allocation failed/,
      );

      assert.equal(hasher.hashCalls.length, 1);
      assert.equal(repository.callsCount, 0, 'No debe llamar a bootstrap() si falló el hashing');
      t.diagnostic('Error propagado correctamente; repositorio intacto (0 llamadas).');
    });

    test('si el repositorio falla (ej. root ya existe o error de BD), propaga el error', async (t) => {
      const hasher = new SpyPasswordHasher();
      const repository = new SpyBootstrapPort();
      repository.failWith = new Error('ROOT_ALREADY_EXISTS');

      const useCase = new BootstrapRootAdminUseCase(hasher, repository);
      t.diagnostic('Simulando fallo en RootAdminBootstrapPort.bootstrap()...');

      await assert.rejects(
        () =>
          useCase.execute({
            email: 'root@hortigen.local',
            displayName: 'Root Admin',
            password: 'Correct-Horse-Battery-2026',
          }),
        /ROOT_ALREADY_EXISTS/,
      );

      assert.equal(hasher.hashCalls.length, 1);
      assert.equal(repository.callsCount, 1);
      t.diagnostic('Error de persistencia propagado correctamente tras intentar guardar.');
    });
  });
});