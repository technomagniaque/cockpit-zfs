import { legacy } from '@45drives/houston-common-lib';
// @ts-ignore
import permissions_script from "../scripts/zfs-permissions.py?raw";

const { errorString, useSpawn } = legacy;

export type AclTag = 'user' | 'group' | 'mask' | 'other';

export interface AclEntry {
	tag: AclTag;
	qualifier: string;
	perms: string;
}

export interface PosixAcl {
	owner: string | null;
	group: string | null;
	flags: string;
	access: AclEntry[];
	default: AclEntry[];
}

export interface PathInfo {
	path: string;
	type: 'dir' | 'file' | 'link' | 'other';
	mode: string;
	symbolic: string;
	uid: number;
	owner: string | null;
	gid: number;
	group: string | null;
	setgid: boolean;
	sticky: boolean;
	xattrs: string[];
	has_ntacl: boolean;
	has_posix_acl: boolean;
	immutable: boolean;
	append_only: boolean;
	/** ACL telle que vue par un client NFSv4 (rendu nfs4_getfacl, noms user@domaine ; nobody si sans nom) */
	nfs4_text?: string[];
	/** même rendu avec identifiants numériques (sec=sys et nfs4_disable_idmapping=Y) */
	nfs4_numeric_text?: string[];
	nfs4_deny?: number;
}

export interface IdmapInfo {
	domain: string;
	domain_source: string;
	/** /sys/module/nfsd/parameters/nfs4_disable_idmapping ; null si nfsd n'est pas chargé */
	disable_idmapping: boolean | null;
	nfsd_loaded: boolean;
	nobody_user?: string;
	nobody_group?: string;
}

/** Rendu numérique par défaut : nfs4_disable_idmapping vaut Y par défaut (sec=sys → identifiants). */
export function prefersNumeric(idmap?: IdmapInfo | null) {
	return idmap?.disable_idmapping !== false;
}

export interface Nfs4Ace {
	type: number;
	flag: number;
	mask: number;
	who: 'OWNER@' | 'GROUP@' | 'EVERYONE@' | 'named';
	id: number | null;
	group: boolean;
	text: string;
}

export interface Nfs4View {
	aces?: Nfs4Ace[];
	/** rendu nfs4_getfacl avec noms user@domaine */
	text?: string[];
	/** rendu avec identifiants numériques (sec=sys et nfs4_disable_idmapping=Y) */
	numeric_text?: string[];
	deny_count?: number;
	notes?: string[];
	idmap?: IdmapInfo;
	error?: string;
	/** le FS n'a pas d'ACL POSIX : knfsd n'annonce pas l'attribut ACL */
	unsupported?: boolean;
	message?: string;
}

export interface Nfs4NativeSupport {
	supported: boolean;
	hints: string[];
	message: string;
}

/** Vue d'un client NFSv3 (protocole NFSACL : ACL POSIX transmises telles quelles, identifiants numériques). */
export interface Nfs3View {
	text?: string[];
	numeric_text?: string[];
	entries_access?: number;
	entries_default?: number;
	limit?: number;
	over_limit?: boolean;
	posix_fs?: boolean;
	notes?: string[];
	error?: string;
}

export interface Nfs4TranslateResult {
	representable: boolean;
	error: string | null;
	is_dir: boolean;
	access?: AclEntry[];
	/** null : aucune ACE héritable, l'ACL par défaut actuelle est conservée */
	default?: AclEntry[] | null;
	default_unchanged?: boolean;
	current_default?: AclEntry[];
	mode?: string | null;
	readback?: string[];
	notes?: string[];
	idmap: IdmapInfo;
}

export interface InspectResult {
	path: string;
	dataset: string;
	mountpoint: string;
	props: Record<string, { value: string; source: string }>;
	info: PathInfo;
	acl: PosixAcl | null;
	acl_error: string | null;
	children: PathInfo[];
	/** enfants illisibles pendant le scan (signalés au lieu d'être omis) */
	children_errors?: { path: string; error: string }[];
	/** plus d'enfants que children_limit : liste partielle */
	children_truncated?: boolean;
	children_total?: number;
	warnings: string[];
	acl_mode: 'posix' | 'off' | 'nfsv4';
	nfs4_view: Nfs4View | null;
	nfs3_view: Nfs3View | null;
}

export interface NfsFinding {
	level: 'error' | 'warning' | 'info';
	code: string;
	message: string;
}

export interface ExportClient {
	host: string;
	options: string[];
}

export interface ExportEntry {
	path: string;
	file: string;
	line: number;
	clients: ExportClient[];
	source: 'manuel' | 'sharenfs';
	notes: string[];
}

export interface NfsDataset {
	name: string;
	mountpoint: string;
	path: string | null;
	mounted: boolean;
	sharenfs: string;
	sharenfs_source: string;
	sharenfs_on: boolean;
	acltype: string;
	xattr: string;
	exported: boolean;
	exports: ExportEntry[];
	findings: NfsFinding[];
	root_acl_entries?: { access: number | null; default: number | null };
	compat: { v3: boolean; v41: boolean; summary: string };
}

export interface NfsDatasetsResult {
	dataset: string;
	datasets: NfsDataset[];
	exports: ExportEntry[];
	exports_files: string[];
	/** fichiers d'export illisibles (doublons et conflits non vérifiables) */
	exports_errors?: string[];
	notes: string[];
}

export interface SharenfsPlan {
	dry_run: boolean;
	command: string;
	notes: string[];
	current?: string;
	current_source?: string;
	/** dataset et descendants qui hériteront de la valeur */
	affected?: string[];
	/** lignes que OpenZFS écrira dans /etc/exports.d/zfs.exports */
	preview?: string[];
}

export interface NfsGenerateResult {
	format: 'exports' | 'sharenfs';
	lines: { name: string; line: string }[];
	commands: { name: string; value: string; command: string }[];
	skipped: { name: string; reason: string }[];
	notes: string[];
	text: string;
}

export interface WalkOptions {
	recursive?: boolean;
	include_root?: boolean;
	cross_datasets?: boolean;
	max_depth?: number | null;
	include?: string[];
	exclude?: string[];
	types?: 'all' | 'files' | 'dirs';
}

export interface PlanResult {
	dry_run: boolean;
	count: number;
	sample: { path: string; change: string }[];
	commands: string[];
	errors: { path: string; error: string }[];
	error_count: number;
	backup?: BackupMeta | null;
	missing?: number;
	/** restauration : la sauvegarde source était coupée (relue jusqu'au dernier enregistrement complet) */
	truncated?: boolean;
	[key: string]: unknown;
}

export interface BackupMeta {
	id: string;
	path: string;
	dataset: string;
	reason: string;
	created: number;
	entries: number;
	size: number;
	/** running : opération en cours ou tuée sans nettoyage ; interrupted : arrêtée (signal, erreur) mais restaurable ;
	 *  failed : la sauvegarde n'a plus pu être écrite (disque plein…), opération arrêtée, restaurable jusqu'au dernier objet */
	state?: 'running' | 'done' | 'interrupted' | 'failed';
	/** message de l'erreur d'écriture (state = failed) */
	error?: string;
}

export interface AuditResult {
	path: string;
	dataset: string;
	acl_mode: string;
	total: number;
	files: number;
	dirs: number;
	truncated: boolean;
	/** objets illisibles pendant l'audit (non comptés dans les constats) */
	errors?: { path: string; error: string }[];
	error_count?: number;
	counts: Record<string, number>;
	findings: Record<string, string[]>;
	owners: { id: number; name: string | null; count: number }[];
	groups: { id: number; name: string | null; count: number }[];
	modes: { mode: string; kind: string; count: number }[];
	nfs4?: IdmapInfo & {
		xattr: string;
		acltype: string;
		native: Nfs4NativeSupport;
		orphans: number;
		notes: string[];
	};
}

export interface DelegationWho {
	type: 'user' | 'group' | 'everyone';
	who: string;
	perms: string[];
}

export interface DelegationEntry {
	dataset: string;
	sets: { name: string; perms: string[] }[];
	create: { perms: string[] }[];
	local: DelegationWho[];
	descendent: DelegationWho[];
	both: DelegationWho[];
}

export type ResetMethod =
	| 'unix-mode' | 'strip-acl' | 'acl-template' | 'inherit-parent' | 'mirror-reference'
	| 'from-snapshot' | 'from-backup' | 'clear-ntacl' | 'orphans' | 'takeown' | 'chattr-clear';

export class PermissionsError extends Error {
	trace?: string;
	constructor(message: string, trace?: string) {
		super(message);
		this.trace = trace;
	}
}

/** Exécute une commande du backend Python en root et renvoie le JSON décodé. */
export async function permissionsCall<T = any>(command: string, params: object = {}): Promise<T> {
	let stdout: string;
	try {
		const state = useSpawn(
			['/usr/bin/env', 'python3', '-c', permissions_script, command, JSON.stringify(params)],
			{ superuser: 'try' },
		);
		stdout = (await state.promise()).stdout ?? '';
	} catch (state) {
		throw new PermissionsError(errorString(state));
	}
	let data: any;
	try {
		data = JSON.parse(stdout);
	} catch {
		throw new PermissionsError(`Réponse illisible du backend : ${stdout.slice(0, 300)}`);
	}
	if (!data.ok) {
		throw new PermissionsError(data.error ?? 'Erreur inconnue', data.trace);
	}
	return data as T;
}

export const inspectPath = (path: string) => permissionsCall<InspectResult>('inspect', { path });
export const auditPath = (path: string, opts: WalkOptions & { max_entries?: number; check_flags?: boolean; check_nfs4?: boolean } = {}) =>
	permissionsCall<AuditResult>('audit', { path, ...opts });
export const setAcl = (params: { path: string; action: 'set' | 'modify' | 'remove' | 'remove-default'; access: AclEntry[]; default: AclEntry[]; dry_run: boolean; files_conditional_x?: boolean; backup?: boolean } & WalkOptions) =>
	permissionsCall<PlanResult>('set-acl', params);
export const resetPermissions = (method: ResetMethod, path: string, options: Record<string, unknown>, dryRun: boolean) =>
	permissionsCall<PlanResult>('reset', { ...options, method, path, dry_run: dryRun });
export const listBackups = () => permissionsCall<{ backups: BackupMeta[]; invalid?: { file: string; error: string }[] }>('backups');
/** Suppression définitive : n'appeler qu'après confirmation de l'utilisateur (le backend exige confirm). */
export const deleteBackup = (id: string) => permissionsCall('delete-backup', { id, confirm: true });
export const getDelegation = (dataset: string) =>
	permissionsCall<{ dataset: string; entries: DelegationEntry[]; known_perms: string[]; raw: string }>('delegation', { dataset });
/** Permissions refusées pour « tout le monde » sans confirmation (même liste que EVERYONE_DANGEROUS_PERMS du backend). */
export const EVERYONE_DANGEROUS_PERMS = ['allow', 'receive', 'setuid', 'devices', 'create', 'mount', 'destroy', 'rename', 'promote', 'clone', 'zoned'];
export const delegate = (params: { dataset: string; op: 'allow' | 'unallow'; kind: 'user' | 'group' | 'everyone' | 'create' | 'set'; who?: string; scope?: 'local' | 'descendent' | 'both'; perms: string[]; recursive?: boolean; dry_run?: boolean; confirmer_tout_le_monde?: boolean }) =>
	permissionsCall<{ dry_run: boolean; command: string; warnings?: string[]; requires_confirmation?: boolean }>('delegate', params);
export const applyPreset = (dataset: string, preset: string, dryRun: boolean) =>
	permissionsCall<{ dry_run: boolean; changes: { prop: string; from: string; to: string; note?: string }[]; commands: string[]; notes: string[]; errors?: { command: string; error: string }[] }>('preset', { dataset, preset, dry_run: dryRun });
/** Teste un texte nfs4_setfacl : représentable en POSIX par knfsd ? */
export const nfs4Translate = (params: { acl: string; path?: string; is_dir?: boolean; client?: 'nfs4_setfacl' | 'autre' }) =>
	permissionsCall<Nfs4TranslateResult>('nfs4-translate', params);
export const nfsDatasets = (dataset: string, scanAcls = false) =>
	permissionsCall<NfsDatasetsResult>('nfs-datasets', { dataset, scan_acls: scanAcls });
export const nfsGenerate = (params: { dataset: string; clients: string[]; options?: string; format: 'exports' | 'sharenfs'; fsid?: 'guid' | 'none'; include_exported?: boolean }) =>
	permissionsCall<NfsGenerateResult>('nfs-generate', params);
export const nfsSharenfs = (params: { dataset: string; op: 'set' | 'inherit'; value?: string; dry_run: boolean; force?: boolean }) =>
	permissionsCall<SharenfsPlan>('nfs-sharenfs', params);
export const nfsv4Support = () => permissionsCall<Nfs4NativeSupport & { idmap: IdmapInfo }>('nfsv4-support');
export const getMethods = () =>
	permissionsCall<{ methods: Record<ResetMethod, string>; presets: Record<string, string> }>('methods');

/** Snapshots directs d'un dataset (sources pour la restauration des permissions).
 *  Une erreur de zfs list est levée (PermissionsError) : « aucun snapshot » ne doit pas cacher un échec. */
export async function listDatasetSnapshots(dataset: string): Promise<string[]> {
	if (!dataset || dataset.startsWith('-')) throw new PermissionsError(`Nom de dataset invalide : ${dataset}`);
	try {
		const state = useSpawn(['zfs', 'list', '-H', '-t', 'snapshot', '-o', 'name', '-s', 'creation', '-d', '1', '--', dataset], { superuser: 'try' });
		const out = (await state.promise()).stdout ?? '';
		return out.split('\n').map((l: string) => l.trim()).filter(Boolean).reverse();
	} catch (state) {
		throw new PermissionsError(`Liste des snapshots de ${dataset} illisible : ${errorString(state)}`);
	}
}

/** Convertit "rwx" ↔ cases à cocher. */
export function permsToFlags(perms: string) {
	return { r: perms[0] === 'r', w: perms[1] === 'w', x: perms[2] === 'x' || perms[2] === 'X' };
}

export function flagsToPerms(f: { r: boolean; w: boolean; x: boolean }) {
	return `${f.r ? 'r' : '-'}${f.w ? 'w' : '-'}${f.x ? 'x' : '-'}`;
}

/** Libellé lisible d'une entrée d'ACL. */
export function aclEntryLabel(e: AclEntry) {
	switch (e.tag) {
		case 'user': return e.qualifier ? `Utilisateur ${e.qualifier}` : 'Propriétaire';
		case 'group': return e.qualifier ? `Groupe ${e.qualifier}` : 'Groupe propriétaire';
		case 'mask': return 'Masque (droits max. des entrées nommées et du groupe)';
		case 'other': return 'Autres';
	}
}
