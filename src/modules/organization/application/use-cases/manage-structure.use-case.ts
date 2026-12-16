import { randomUUID } from 'node:crypto';

import { auditSuccess } from '../../../../shared/application/audit-success.js';
import type { AccessPolicyPort } from '../../../../shared/application/ports/access-policy.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import { DomainError } from '../../../../shared/domain/domain.errors.js';
import type { Area, Section, UnitChanges } from '../../domain/organization.js';
import type { OrganizationStructurePort } from '../ports/organization.repository.port.js';

export interface NewUnit { readonly code: string; readonly name: string; readonly description?: string }

export class ManageStructureUseCase {
  public constructor(
    private readonly structure: OrganizationStructurePort,
    private readonly policy: AccessPolicyPort,
    private readonly audit: SecurityAuditPort,
    private readonly unitOfWork: UnitOfWorkPort,
  ) {}

  public listAreas(actor: string) {
    return this.read(actor, (context) => this.structure.listAreas(context));
  }

  public getArea(actor: string, areaId: string) {
    return this.read(actor, (context) => this.requireArea(areaId, context));
  }

  public listSections(actor: string, areaId: string) {
    return this.read(actor, async (context) => {
      await this.requireArea(areaId, context);
      return this.structure.listSections(areaId, context);
    });
  }

  public createArea(actor: string, unit: NewUnit) {
    return this.write(actor, 'ORGANIZATION.AREA_CREATED', 'AREA', async (context) => {
      const area = this.newArea(randomUUID(), unit);
      await this.structure.createArea(area, actor, context);
      return area;
    }, (area) => area.areaId);
  }

  public createSection(actor: string, areaId: string, unit: NewUnit) {
    return this.write(actor, 'ORGANIZATION.SECTION_CREATED', 'SECTION', async (context) => {
      if (!(await this.requireArea(areaId, context)).isActive) {
        throw new DomainError('CONFLICT', 'El área está inactiva.');
      }
      const section: Section = { ...this.newArea(areaId, unit), sectionId: randomUUID() };
      await this.structure.createSection(section, actor, context);
      return section;
    }, (section) => section.sectionId);
  }

  public updateArea(actor: string, areaId: string, changes: UnitChanges) {
    return this.write(actor, 'ORGANIZATION.AREA_UPDATED', 'AREA', async (context) => {
      await this.requireArea(areaId, context);
      await this.assertCanDeactivate(areaId, changes, context);
      await this.structure.updateArea(areaId, changes, context);
      return this.requireArea(areaId, context);
    }, () => areaId);
  }

  public updateSection(actor: string, sectionId: string, changes: UnitChanges) {
    return this.write(actor, 'ORGANIZATION.SECTION_UPDATED', 'SECTION', async (context) => {
      await this.requireSection(sectionId, context);
      await this.assertCanDeactivate(sectionId, changes, context);
      await this.structure.updateSection(sectionId, changes, context);
      return this.requireSection(sectionId, context);
    }, () => sectionId);
  }

  private newArea(areaId: string, unit: NewUnit): Area {
    return { areaId, code: unit.code, name: unit.name.trim(), description: unit.description ?? null, isActive: true };
  }

  private async requireArea(areaId: string, context: TransactionContext): Promise<Area> {
    const area = await this.structure.findArea(areaId, context);
    if (!area) throw new DomainError('NOT_FOUND', 'Área no encontrada.');
    return area;
  }

  private async requireSection(sectionId: string, context: TransactionContext): Promise<Section> {
    const section = await this.structure.findSection(sectionId, context);
    if (!section) throw new DomainError('NOT_FOUND', 'Sección no encontrada.');
    return section;
  }

  private async assertCanDeactivate(unitId: string, changes: UnitChanges, context: TransactionContext) {
    if (changes.isActive === false && await this.structure.hasActiveMembers(unitId, context)) {
      throw new DomainError('CONFLICT', 'Reasigna a sus integrantes antes de desactivar.');
    }
  }

  private read<T>(actor: string, operation: (context: TransactionContext) => Promise<T>): Promise<T> {
    return this.unitOfWork.execute(async (context) => {
      await this.policy.requireActor(actor, 'organization.read', context);
      return operation(context);
    });
  }

  private write<T>(
    actorUserId: string,
    eventType: string,
    resourceType: string,
    operation: (context: TransactionContext) => Promise<T>,
    idOf: (result: T) => string,
  ): Promise<T> {
    return this.unitOfWork.execute(async (context) => {
      await this.policy.requireActor(actorUserId, 'organization.manage', context);
      const result = await operation(context);
      await auditSuccess(this.audit, { actorUserId, eventType, resourceType, resourceId: idOf(result) }, context);
      return result;
    });
  }
}
