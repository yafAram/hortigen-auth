
import { confirm, input, password } from '@inquirer/prompts';

import { loadConfig } from '../../../../app/config/environment.js';

import { createIdentityPersistence } from '../../../../app/composition-root/create-identity-persistence.js';

import { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';

import { Argon2PasswordHasher } from '../../infrastructure/cryptography/argon2-password-hasher.js';

import { BootstrapRootAdminUseCase } from '../../application/use-cases/bootstrap-root-admin.use-case.js';

import {
  EmailAlreadyExistsError,
  InvalidUserDataError,
  RootAdminAlreadyBootstrappedError,
  RootAdminRoleNotConfiguredError,
} from '../../domain/identity.errors.js';

/**
 * Ejecuta la inicialización controlada del administrador raíz.
 *
 * Este proceso es local y no expone una ruta HTTP pública.
 */
async function run(): Promise<void> {
  const config = loadConfig();

  if (!config.database.enabled) {
    throw new Error(
      'Activa DATABASE_ENABLED=true antes de ejecutar el bootstrap.',
    );
  }

  const database = new SqlServerConnection(config.database);

  try {
    await database.connect();

    // Composition Root de persistencia.
    const persistence = createIdentityPersistence(database);

    // Construcción del caso de uso.
    const useCase = new BootstrapRootAdminUseCase(
      new Argon2PasswordHasher(),
      persistence.rootAdminBootstrap,
    );

    console.log(
      '\nHORTIGEN AUTH — Inicialización del administrador raíz\n',
    );

    const email = await input({
      message: 'Correo electrónico:',
      validate: (value) =>
        /^\S+@\S+\.\S+$/.test(value.trim()) ||
        'Ingresa un correo válido.',
    });

    const displayName = await input({
      message: 'Nombre completo:',
      validate: (value) =>
        value.trim().length >= 2 ||
        'Ingresa al menos 2 caracteres.',
    });

    const firstPassword = await password({
      message: 'Contraseña inicial (mínimo 12 caracteres):',
      mask: '*',
      validate: (value) =>
        value.length >= 12 ||
        'La contraseña debe tener al menos 12 caracteres.',
    });

    const secondPassword = await password({
      message: 'Confirma la contraseña:',
      mask: '*',
    });

    if (firstPassword !== secondPassword) {
      throw new InvalidUserDataError(
        'Las contraseñas no coinciden.',
      );
    }

    const accepted = await confirm({
      message: `¿Crear el administrador raíz para ${email.trim()}?`,
      default: false,
    });

    if (!accepted) {
      console.log('Operación cancelada. No se realizaron cambios.');
      return;
    }

    const result = await useCase.execute({
      email,
      displayName,
      password: firstPassword,
    });

    console.log('\nAdministrador raíz creado correctamente.');
    console.log(`UserId: ${result.userId}`);
    console.log(`Correo: ${result.email}`);
    console.log(`Estado: ${result.status}`);

    console.log(
      'El usuario deberá completar el enrolamiento MFA antes de obtener una sesión autenticada.',
    );
  } catch (error) {
    if (
      error instanceof RootAdminAlreadyBootstrappedError ||
      error instanceof EmailAlreadyExistsError ||
      error instanceof RootAdminRoleNotConfiguredError ||
      error instanceof InvalidUserDataError
    ) {
      console.error(
        `No se pudo completar el bootstrap: ${error.message}`,
      );

      process.exitCode = 1;
    } else {
      console.error(
        'No se pudo completar el bootstrap por un error interno. Revisa la configuración y los registros del servidor.',
      );

      process.exitCode = 1;
    }
  } finally {
    await database.close().catch(() => undefined);
  }
}

run().catch(() => {
  console.error(
    'No fue posible ejecutar el comando de inicialización.',
  );

  process.exitCode = 1;
});
