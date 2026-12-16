import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import type { Area, Position, Section, UnitChanges } from '../../domain/organization.js';

export interface OrganizationStructurePort {
  listAreas(context: TransactionContext): Promise<Area[]>;
  findArea(areaId: string, context: TransactionContext): Promise<Area | null>;
  createArea(area: Area, actorUserId: string, context: TransactionContext): Promise<void>;
  updateArea(areaId: string, changes: UnitChanges, context: TransactionContext): Promise<void>;
  listSections(areaId: string, context: TransactionContext): Promise<Section[]>;
  findSection(sectionId: string, context: TransactionContext): Promise<Section | null>;
  createSection(section: Section, actorUserId: string, context: TransactionContext): Promise<void>;
  updateSection(sectionId: string, changes: UnitChanges, context: TransactionContext): Promise<void>;
  /** Acepta un areaId o un sectionId. */
  hasActiveMembers(unitId: string, context: TransactionContext): Promise<boolean>;
}

export interface OrganizationAssignment {
  readonly assignmentId: string;
  readonly userId: string;
  readonly areaId: string;
  readonly sectionId: string | null;
  readonly position: Position;
}

export interface OrganizationAssignmentPort {
  findActive(userId: string, context: TransactionContext): Promise<OrganizationAssignment | null>;
  create(assignment: OrganizationAssignment, actorUserId: string, context: TransactionContext): Promise<void>;
  end(userId: string, actorUserId: string, context: TransactionContext): Promise<void>;
  listMembers(
    areaId: string,
    scopeRootUserId: string | null,
    context: TransactionContext,
  ): Promise<(OrganizationAssignment & { displayName: string; email: string })[]>;
}
