<template>
	<div class="space-y-3">
		<!-- Sélection du dataset et du chemin -->
		<Card :titleSection="true" :contentSection="true" :footerSection="false" bgColor="bg-default">
			<template #title>
				<div class="text-lg font-semibold text-default">Permissions</div>
			</template>
			<template #content>
				<div class="grid grid-cols-1 md:grid-cols-3 gap-3 text-sm">
					<div>
						<label class="block text-default">Dataset</label>
						<select v-model="selectedDataset" class="input-textlike bg-default w-full">
							<option value="" disabled>Choisir un dataset…</option>
							<option v-for="d in mountedDatasets" :key="d.name" :value="d.name">{{ d.name }}</option>
						</select>
					</div>
					<div class="md:col-span-2">
						<label class="block text-default">Chemin (dans le dataset)</label>
						<div class="flex flex-row gap-2">
							<input v-model="path" class="input-textlike bg-default w-full font-mono" @keyup.enter="inspect" />
							<button class="btn btn-primary" :disabled="!path || busy" @click="inspect">Inspecter</button>
						</div>
					</div>
				</div>
				<div v-if="state" class="mt-3 grid grid-cols-2 md:grid-cols-6 gap-2 text-sm">
					<div v-for="p in shownProps" :key="p" class="rounded border border-default px-2 py-1">
						<div class="text-xs text-muted">{{ p }}</div>
						<div class="font-mono text-default">
							{{ state.props[p]?.value ?? '—' }}
							<span v-if="state.props[p]?.source === 'local'" class="text-xs text-muted">(local)</span>
						</div>
					</div>
				</div>
				<ul v-if="state?.warnings.length" class="mt-2 text-sm text-warning list-disc pl-5">
					<li v-for="w in state.warnings" :key="w">{{ w }}</li>
				</ul>
			</template>
		</Card>

		<div v-if="state" class="border-b border-default">
			<nav class="-mb-px flex flex-wrap gap-1">
				<a v-for="t in tabs" :key="t.id" @click.prevent="tab = t.id"
					:class="[tab === t.id ? 'border-default text-default' : 'border-transparent text-secondary hover:text-default', 'cursor-pointer whitespace-nowrap border-b-2 py-2 px-3 text-sm font-medium']">
					{{ t.label }}
				</a>
			</nav>
		</div>

		<div v-if="state" class="rounded-lg shadow bg-default p-3">
			<!-- État & ACL -->
			<div v-if="tab === 'acl'" class="space-y-4">
				<div class="grid grid-cols-2 md:grid-cols-4 gap-2 text-sm">
					<div><span class="text-muted">Type</span> <span class="text-default">{{ state.info.type }}</span></div>
					<div><span class="text-muted">Mode</span> <span class="font-mono text-default">{{ state.info.mode }} {{ state.info.symbolic }}</span></div>
					<div><span class="text-muted">Propriétaire</span> <span class="text-default">{{ state.info.owner ?? state.info.uid + ' (orphelin)' }}</span></div>
					<div><span class="text-muted">Groupe</span> <span class="text-default">{{ state.info.group ?? state.info.gid + ' (orphelin)' }}</span></div>
					<div v-if="state.info.immutable" class="text-danger">immutable</div>
					<div v-if="state.info.has_ntacl" class="text-warning">ACL NT (security.NTACL)</div>
					<div v-if="state.info.xattrs.length" class="md:col-span-4 text-xs text-muted">
						xattrs : <span class="font-mono">{{ state.info.xattrs.join(', ') }}</span>
					</div>
				</div>
				<AclEditor :path="state.path" :acl="state.acl" :aclMode="state.acl_mode" :isDir="state.info.type === 'dir'" @changed="inspect" />
				<Nfs4Panel :view="state.nfs4_view" :v3="state.nfs3_view" :path="state.path" :isDir="state.info.type === 'dir'" />
				<details v-if="state.children.length" class="text-sm">
					<summary class="cursor-pointer text-default font-medium">
						Contenu ({{ state.children.length }}{{ state.children_truncated ? ' sur ' + state.children_total : '' }})
					</summary>
					<ul v-if="state.children_errors?.length" class="text-xs font-mono text-danger">
						<li v-for="e in state.children_errors" :key="e.path" class="break-all">{{ e.path }} — {{ e.error }}</li>
					</ul>
					<table class="w-full mt-1 text-xs">
						<thead><tr class="text-left text-muted"><th>Nom</th><th>Mode</th><th>Propriétaire</th><th>Groupe</th><th>Indicateurs</th></tr></thead>
						<tbody>
							<tr v-for="c in state.children" :key="c.path" class="border-t border-default"
								:class="c.type === 'dir' || c.type === 'file' ? 'hover:bg-accent cursor-pointer' : 'text-muted'"
								:title="c.type === 'link' ? 'Lien symbolique : non suivi' : childNfs4(c) ? 'Vue NFSv4 :\n' + childNfs4(c) : ''"
								@click="(c.type === 'dir' || c.type === 'file') && open(c.path)">
								<td class="font-mono py-0.5 text-default">{{ basename(c.path) }}{{ c.type === 'dir' ? '/' : c.type === 'link' ? ' →' : '' }}</td>
								<td class="font-mono text-default">{{ c.symbolic }}</td>
								<td class="text-default">{{ c.owner ?? c.uid }}</td>
								<td class="text-default">{{ c.group ?? c.gid }}</td>
								<td class="text-muted">{{ flags(c) }}</td>
							</tr>
						</tbody>
					</table>
				</details>
			</div>

			<!-- Réinitialisation -->
			<ResetPanel v-else-if="tab === 'reset'" :path="state.path" :dataset="state.dataset" :aclMode="state.acl_mode" @changed="inspect" />

			<!-- Audit -->
			<div v-else-if="tab === 'audit'" class="space-y-3 text-sm">
				<div class="flex flex-row gap-3 items-center">
					<button class="btn btn-primary" :disabled="busy" @click="audit">Lancer l'audit</button>
					<label class="flex items-center gap-2 text-default">
						<input type="checkbox" v-model="auditCross" class="input-checkbox" /> Traverser les datasets enfants
					</label>
					<label class="flex items-center gap-2 text-default">
						<input type="checkbox" v-model="auditFlags" class="input-checkbox" /> Vérifier immutable (plus lent)
					</label>
				</div>
				<template v-if="auditResult">
					<div class="text-default">
						{{ auditResult.total }} objets ({{ auditResult.dirs }} dossiers, {{ auditResult.files }} fichiers)
						<span v-if="auditResult.truncated" class="text-warning">— tronqué</span>
						<span v-if="auditResult.error_count" class="text-danger">— {{ auditResult.error_count }} objet(s) illisible(s)</span>
						<ul v-if="auditResult.errors?.length" class="text-xs font-mono text-danger">
							<li v-for="(e, i) in auditResult.errors" :key="i" class="break-all">{{ e.path }} — {{ e.error }}</li>
						</ul>
					</div>
					<div v-if="auditResult.nfs4" class="rounded border border-default p-2 space-y-1">
						<div class="font-medium text-default">NFSv4.1</div>
						<div class="text-default">
							Domaine <span class="font-mono">{{ auditResult.nfs4.domain }}</span> ({{ auditResult.nfs4.domain_source }}) —
							nfs4_disable_idmapping :
							<span class="font-mono">{{ auditResult.nfs4.disable_idmapping === null ? 'nfsd non chargé' : auditResult.nfs4.disable_idmapping ? 'Y' : 'N' }}</span>
							— acltype <span class="font-mono">{{ auditResult.nfs4.acltype }}</span>,
							xattr <span class="font-mono">{{ auditResult.nfs4.xattr }}</span>
						</div>
						<div class="text-muted">{{ auditResult.nfs4.native.message }}</div>
						<ul v-if="auditResult.nfs4.notes.length" class="list-disc pl-5 text-warning">
							<li v-for="n in auditResult.nfs4.notes" :key="n">{{ n }}</li>
						</ul>
					</div>
					<div class="grid grid-cols-1 md:grid-cols-2 gap-2">
						<details v-for="(label, key) in findingLabels" :key="key" class="rounded border border-default p-2"
							:class="{ 'opacity-50': !auditResult.counts[key] }">
							<summary class="cursor-pointer text-default">
								{{ label }} : <span class="font-semibold">{{ auditResult.counts[key] ?? 0 }}</span>
							</summary>
							<ul class="font-mono text-xs mt-1 max-h-48 overflow-auto">
								<li v-for="p in auditResult.findings[key]" :key="p" class="break-all cursor-pointer hover:underline text-default" @click="open(p)">{{ p }}</li>
							</ul>
						</details>
					</div>
					<div class="grid grid-cols-1 md:grid-cols-3 gap-3">
						<div>
							<div class="font-medium text-default">Propriétaires</div>
							<div v-for="o in auditResult.owners" :key="o.id" class="flex justify-between text-default">
								<span>{{ o.name ?? o.id + ' (orphelin)' }}</span><span>{{ o.count }}</span>
							</div>
						</div>
						<div>
							<div class="font-medium text-default">Groupes</div>
							<div v-for="g in auditResult.groups" :key="g.id" class="flex justify-between text-default">
								<span>{{ g.name ?? g.id + ' (orphelin)' }}</span><span>{{ g.count }}</span>
							</div>
						</div>
						<div>
							<div class="font-medium text-default">Modes</div>
							<div v-for="m in auditResult.modes" :key="m.mode + m.kind" class="flex justify-between font-mono text-default">
								<span>{{ m.mode }} {{ m.kind }}</span><span>{{ m.count }}</span>
							</div>
						</div>
					</div>
				</template>
			</div>

			<!-- Délégation zfs allow -->
			<DelegationPanel v-else-if="tab === 'delegation'" :dataset="state.dataset" />

			<!-- NFSv3 + NFSv4.1 sur tous les datasets -->
			<NfsPanel v-else-if="tab === 'nfs'" :dataset="state.dataset" />

			<!-- Sauvegardes -->
			<div v-else-if="tab === 'backups'" class="text-sm space-y-2">
				<p class="text-muted">
					État (propriétaire, mode, ACL, ACL NT, attributs DOS, immutable) de chaque objet, enregistré juste avant sa
					modification lors d'une réinitialisation ou d'une édition d'ACL, dans
					<span class="font-mono">/var/lib/cockpit-zfs/permission-backups</span>. Restaurez-les depuis l'onglet
					« Réinitialiser » (méthode « Restaurer une sauvegarde »).
				</p>
				<table class="w-full">
					<thead><tr class="text-left text-muted"><th>Date</th><th>Chemin</th><th>Motif</th><th>Entrées</th><th></th></tr></thead>
					<tbody>
						<tr v-for="b in backups" :key="b.id" class="border-t border-default">
							<td class="py-1 text-default">{{ new Date(b.created * 1000).toLocaleString() }}</td>
							<td class="font-mono text-default break-all">{{ b.path }}</td>
							<td class="text-default">{{ b.reason }}</td>
							<td class="text-default">
								{{ b.entries }}
								<span v-if="b.state === 'interrupted'" class="text-warning">(opération interrompue)</span>
								<span v-else-if="b.state === 'running'" class="text-warning">(en cours ou tuée)</span>
								<span v-else-if="b.state === 'failed'" class="text-danger">(écriture interrompue : {{ b.error }})</span>
							</td>
							<td class="text-right">
								<button class="text-danger text-xs" @click="removeBackup(b.id)">
									{{ deletePending === b.id ? 'confirmer la suppression définitive' : 'supprimer' }}
								</button>
							</td>
						</tr>
					</tbody>
				</table>
				<div v-if="!backups.length" class="text-muted">Aucune sauvegarde.</div>
				<div v-for="i in invalidBackups" :key="i.file" class="text-danger">Métadonnées illisibles : {{ i.file }} ({{ i.error }})</div>
			</div>

			<!-- Préréglages de propriétés -->
			<div v-else-if="tab === 'presets'" class="text-sm space-y-3">
				<p class="text-muted">
					Propriétés ZFS liées aux permissions, appliquées sur <span class="font-mono">{{ state.dataset }}</span>.
					Sous Linux, <span class="font-mono">aclinherit</span> et <span class="font-mono">aclmode</span> ne
					concernent que les ACL NFSv4 : ils sont sans effet en <span class="font-mono">posixacl</span>.
				</p>
				<div class="flex flex-row gap-2 items-end">
					<div>
						<label class="block text-default">Préréglage</label>
						<select v-model="preset" class="input-textlike bg-default">
							<option v-for="(label, id) in presets" :key="id" :value="id">{{ label }}</option>
						</select>
					</div>
					<button class="btn btn-secondary" :disabled="busy" @click="runPreset(true)">Simuler</button>
					<button class="btn btn-primary" :disabled="busy || !presetArmed" @click="runPreset(false)">Appliquer</button>
				</div>
				<div v-if="presetPlan" class="rounded border border-default p-2">
					<div v-for="c in presetPlan.changes" :key="c.prop" class="font-mono text-default">
						{{ c.prop }} : {{ c.from }} → {{ c.to }} <span v-if="c.note" class="text-warning font-sans">({{ c.note }})</span>
					</div>
					<div v-if="!presetPlan.changes.length" class="text-success">Déjà conforme.</div>
					<pre v-if="presetPlan.commands.length" class="font-mono text-xs mt-2 text-default">{{ presetPlan.commands.join('\n') }}</pre>
					<ul class="list-disc pl-5 text-muted mt-1"><li v-for="n in presetPlan.notes" :key="n">{{ n }}</li></ul>
					<div v-for="e in presetPlan.errors ?? []" :key="e.command" class="text-danger">{{ e.command }} : {{ e.error }}</div>
				</div>
			</div>
		</div>
	</div>
</template>

<script setup lang="ts">
import { ref, computed, inject, watch, type Ref } from 'vue';
import { pushNotification, Notification } from '@45drives/houston-common-ui';
import type { ZFSFileSystemInfo } from '@45drives/houston-common-lib';
import Card from '../common/Card.vue';
import AclEditor from './AclEditor.vue';
import Nfs4Panel from './Nfs4Panel.vue';
import ResetPanel from './ResetPanel.vue';
import DelegationPanel from './DelegationPanel.vue';
import NfsPanel from './NfsPanel.vue';
import {
	type InspectResult, type AuditResult, type BackupMeta, type PathInfo,
	inspectPath, auditPath, listBackups, deleteBackup, applyPreset, prefersNumeric,
} from '../../composables/permissions';

const datasets = inject<Ref<ZFSFileSystemInfo[]>>('datasets')!;

const mountedDatasets = computed(() =>
	(datasets?.value ?? []).filter((d: any) => d.mountpoint && String(d.mountpoint).startsWith('/')));

const selectedDataset = ref('');
const path = ref('');
const state = ref<InspectResult | null>(null);
const busy = ref(false);
const tab = ref<'acl' | 'reset' | 'audit' | 'delegation' | 'nfs' | 'backups' | 'presets'>('acl');
const tabs = [
	{ id: 'acl', label: 'État & ACL' },
	{ id: 'reset', label: 'Réinitialiser' },
	{ id: 'audit', label: 'Audit' },
	{ id: 'delegation', label: 'Délégation zfs allow' },
	{ id: 'nfs', label: 'NFS (v3 + v4.1)' },
	{ id: 'backups', label: 'Sauvegardes' },
	{ id: 'presets', label: 'Préréglages' },
] as const;
const shownProps = ['acltype', 'xattr', 'aclinherit', 'aclmode', 'dnodesize', 'normalization'];

watch(selectedDataset, (name) => {
	const ds: any = mountedDatasets.value.find((d: any) => d.name === name);
	if (ds) {
		path.value = ds.mountpoint;
		inspect();
	}
});

async function inspect() {
	if (!path.value) return;
	busy.value = true;
	try {
		state.value = await inspectPath(path.value);
		path.value = state.value.path;
		if (state.value.dataset !== selectedDataset.value) selectedDataset.value = state.value.dataset;
	} catch (e: any) {
		pushNotification(new Notification('Inspection impossible', e.message, 'error', 6000));
	} finally {
		busy.value = false;
	}
}

function open(p: string) {
	path.value = p;
	tab.value = 'acl';
	inspect();
}

const basename = (p: string) => p.split('/').pop();
// même rendu que le panneau NFS : numérique quand nfs4_disable_idmapping n'est pas explicitement N
const childNfs4 = (c: PathInfo) => {
	const t = prefersNumeric(state.value?.nfs4_view?.idmap) ? c.nfs4_numeric_text : c.nfs4_text;
	return t?.length ? t.join('\n') : '';
};
const flags = (c: PathInfo) => [
	c.setgid && 'setgid', c.sticky && 'sticky', c.has_posix_acl && 'ACL', c.has_ntacl && 'NTACL', c.immutable && 'immutable',
	c.nfs4_deny && 'DENY NFSv4',
].filter(Boolean).join(' ');

// ---- audit
const auditResult = ref<AuditResult | null>(null);
const auditCross = ref(false);
const auditFlags = ref(true);
const findingLabels: Record<string, string> = {
	world_writable: 'Inscriptibles par tous (sans sticky)',
	orphan_uid: 'UID orphelins',
	orphan_gid: 'GID orphelins',
	foreign_group: 'Groupe différent de la racine',
	dir_missing_setgid: 'Dossiers sans setgid (racine setgid)',
	posix_acl: 'Avec ACL POSIX étendues',
	ignored_posix_acl: 'ACL POSIX ignorées (acltype=off)',
	ntacl: 'Avec ACL NT (security.NTACL)',
	immutable: 'Immutable / append-only',
	setuid: 'Fichiers setuid / setgid',
	nfs4_deny: 'NFSv4 : ACE DENY générées par knfsd',
	nfs4_over_mask: 'NFSv4 : entrées bornées par le masque',
	nfs4_unnamed_principal: 'NFSv4 : entrées nommées sans nom (UID/GID)',
};
async function audit() {
	busy.value = true;
	try {
		auditResult.value = await auditPath(state.value!.path, { cross_datasets: auditCross.value, check_flags: auditFlags.value });
	} catch (e: any) {
		pushNotification(new Notification('Audit impossible', e.message, 'error', 6000));
	} finally {
		busy.value = false;
	}
}

// ---- sauvegardes
const backups = ref<BackupMeta[]>([]);
const invalidBackups = ref<{ file: string; error: string }[]>([]);
/** sauvegarde dont la suppression attend la 2e pression (suppression définitive) */
const deletePending = ref<string | null>(null);
async function loadBackups() {
	deletePending.value = null;
	try {
		const r = await listBackups();
		backups.value = r.backups;
		invalidBackups.value = r.invalid ?? [];
	} catch (e: any) {
		backups.value = [];
		invalidBackups.value = [];
		pushNotification(new Notification('Liste des sauvegardes illisible', e.message, 'error', 6000));
	}
}
async function removeBackup(id: string) {
	// 1re pression : arme la confirmation ; 2e pression sur la même ligne : suppression
	if (deletePending.value !== id) {
		deletePending.value = id;
		return;
	}
	deletePending.value = null;
	try {
		await deleteBackup(id);
		await loadBackups();
	} catch (e: any) {
		pushNotification(new Notification('Suppression impossible', e.message, 'error', 6000));
	}
}

// ---- préréglages
const presets: Record<string, string> = {
	'posixacl-smb': 'ACL POSIX pour SMB (Samba / ksmbd acl_xattr)',
	'noacl-unix': 'Droits Unix seulement (noacl)',
	'macos-smb': 'Partage fréquenté par macOS',
	'nfsv4-posix': 'Partage NFSv4.1 sur OpenZFS Linux (ACL POSIX traduites par knfsd)',
	'nfsv4': 'ACL NFSv4 natives (FreeBSD / TrueNAS seulement)',
};
const preset = ref('posixacl-smb');
const presetPlan = ref<Awaited<ReturnType<typeof applyPreset>> | null>(null);
/** dataset de la dernière simulation : « Appliquer » n'agit que sur le plan simulé, pour ce dataset-là */
const presetDataset = ref<string | null>(null);
const presetArmed = computed(() => !!presetPlan.value?.dry_run && !!presetPlan.value.commands.length
	&& presetDataset.value === state.value?.dataset);
async function runPreset(dryRun: boolean) {
	if (!dryRun && !presetArmed.value) return;
	busy.value = true;
	const dataset = state.value!.dataset;
	try {
		presetPlan.value = await applyPreset(dataset, preset.value, dryRun);
		presetDataset.value = dataset;
		if (!dryRun) {
			pushNotification(new Notification('Préréglage appliqué', presetPlan.value.commands.join('\n') || 'Aucun changement',
				presetPlan.value.errors?.length ? 'warning' : 'success', 6000));
			await inspect();
		}
	} catch (e: any) {
		pushNotification(new Notification('Préréglage impossible', e.message, 'error', 6000));
	} finally {
		busy.value = false;
	}
}
watch([preset, () => state.value?.dataset], () => (presetPlan.value = null));

watch(tab, (t) => {
	if (t === 'backups') loadBackups();
});
</script>
