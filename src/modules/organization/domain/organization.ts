import { DomainError } from '../../../shared/domain/domain.errors.js';

export const POSITIONS = ['AREA_MANAGER', 'SECTION_MANAGER', 'EMPLOYEE'] as const;
export type Position = (typeof POSITIONS)[number];

export interface Area {
  readonly areaId: string;
  readonly code: string;
  readonly name: string;
  readonly description: string | null;
  readonly isActive: boolean;
}

export interface Section extends Area {
  readonly sectionId: string;
}

export interface UnitChanges {
  readonly name?: string;
  readonly description?: string;
  readonly isActive?: boolean;
}

export function assertPositionPlacement(position: Position, sectionId: string | null): void {
  if ((position === 'AREA_MANAGER') !== (sectionId === null)) {
    throw new DomainError('INVALID', 'AREA_MANAGER no lleva sectionId; las demás posiciones lo requieren.');
  }
}
