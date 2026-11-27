import type { User } from '../../domain/user.entity.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Puerto de persistencia para la entidad User.
 *
 * La aplicación conoce este contrato, nunca la implementación SQL.
 */
export interface UserRepositoryPort {
  findById(
    userId: string,
    context?: TransactionContext
  ): Promise<User | null>;

  findByNormalizedEmail(
    normalizedEmail: string,
    context?: TransactionContext
  ): Promise<User | null>;

  existsByNormalizedEmail(
    normalizedEmail: string,
    context?: TransactionContext
  ): Promise<boolean>;

  save(
    user: User,
    context?: TransactionContext
  ): Promise<void>;
}