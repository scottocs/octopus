import re
import threading
import time

from benchmark.utils import Print

from .client import RegionalEcsApi
from .models import CloudHost, RegionPlan
from .parallel import ParallelStageError, parallel_map


class InstanceManagerError(RuntimeError):
    pass


def _campaign_id(value):
    value = str(value).strip()
    if not value or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", value):
        raise InstanceManagerError(
            "campaign ID must be 1-63 characters using letters, numbers, dot, underscore, or hyphen"
        )
    return value


class AliyunInstanceManager:
    def __init__(self, settings, api_factory=None):
        self.settings = settings
        self.api_factory = api_factory or (
            lambda region_id: RegionalEcsApi(
                region_id,
                credentials_file=self.settings.credentials_file,
            )
        )
        self._apis = {}
        self._api_lock = threading.Lock()

    def _api(self, region_id):
        with self._api_lock:
            if region_id not in self._apis:
                self._apis[region_id] = self.api_factory(region_id)
            return self._apis[region_id]

    def _tags(self, campaign_id):
        return {
            "Project": self.settings.project_tag,
            "Campaign": _campaign_id(campaign_id),
            "Role": "consensus-node",
        }

    def plan(self):
        def inspect(region):
            api = self._api(region.id)
            image_id = api.resolve_image(
                region.image_id,
                self.settings.instance.image_name_pattern,
                self.settings.instance.type,
            )
            available, status = api.check_instance_available(
                region.zone_id,
                self.settings.instance.type,
                self.settings.instance,
            )
            return RegionPlan(
                region_id=region.id,
                region_name=region.name,
                zone_id=region.zone_id,
                instance_type=self.settings.instance.type,
                image_id=image_id,
                available=available,
                status=status,
            )

        return parallel_map(
            "Alibaba Cloud availability check",
            self.settings.regions,
            inspect,
            key=lambda region: region.id,
            max_workers=self.settings.runtime.max_parallelism,
        )

    def create_campaign(self, campaign_id, instances_per_region=1, timeout_seconds=600):
        campaign_id = _campaign_id(campaign_id)
        instances_per_region = int(instances_per_region)
        if instances_per_region < 1:
            raise InstanceManagerError("instances_per_region must be positive")
        created = {}
        created_lock = threading.Lock()
        hosts = []

        def create_region(region):
            ids, image_id, release_time = self._api(region.id).run_instances(
                region=region,
                settings=self.settings.instance,
                ssh_key_name=self.settings.ssh.key_name,
                campaign_id=campaign_id,
                tags=self._tags(campaign_id),
                amount=instances_per_region,
            )
            with created_lock:
                created[region.id] = list(ids)
            return {
                "region_id": region.id,
                "instance_ids": list(ids),
                "image_id": image_id,
                "auto_release_time": release_time,
            }

        try:
            creation = parallel_map(
                "parallel ECS creation",
                self.settings.regions,
                create_region,
                key=lambda region: region.id,
                max_workers=self.settings.runtime.max_parallelism,
            )
            hosts = self._wait_for_hosts(
                campaign_id, created, timeout_seconds=timeout_seconds
            )
            self.configure_peer_rules(campaign_id, hosts, authorize=True)
            return hosts, creation
        except Exception:
            if hosts:
                try:
                    self.configure_peer_rules(campaign_id, hosts, authorize=False)
                except Exception:
                    pass
            if created:
                self._delete_exact(created, ignore_errors=True)
            raise

    def _wait_for_hosts(self, campaign_id, created, timeout_seconds):
        region_by_id = {region.id: region for region in self.settings.regions}
        ordered_region_ids = [
            region.id for region in self.settings.regions if region.id in created
        ]

        def wait_region(region_id):
            ids = created[region_id]
            deadline = time.monotonic() + timeout_seconds
            while time.monotonic() < deadline:
                instances = self._api(region_id).describe_instances(instance_ids=ids)
                by_id = {instance.instance_id: instance for instance in instances}
                if len(by_id) == len(ids):
                    ready = True
                    for instance_id in ids:
                        instance = by_id[instance_id]
                        public = list(
                            getattr(
                                getattr(instance, "public_ip_address", None),
                                "ip_address",
                                None,
                            )
                            or []
                        )
                        if instance.status != "Running" or not public:
                            ready = False
                            break
                    if ready:
                        return [by_id[instance_id] for instance_id in ids]
                time.sleep(3)
            raise InstanceManagerError(
                f"instances in {region_id} did not become reachable within {timeout_seconds}s"
            )

        groups = parallel_map(
            "wait for ECS running state",
            ordered_region_ids,
            wait_region,
            key=str,
            max_workers=self.settings.runtime.max_parallelism,
        )
        hosts = []
        node_id = 0
        for region_id, instances in zip(ordered_region_ids, groups):
            region = region_by_id[region_id]
            for instance in instances:
                public_ips = list(
                    getattr(
                        getattr(instance, "public_ip_address", None),
                        "ip_address",
                        None,
                    )
                    or []
                )
                vpc = getattr(instance, "vpc_attributes", None)
                private_ips = list(
                    getattr(getattr(vpc, "private_ip_address", None), "ip_address", None)
                    or []
                )
                hosts.append(
                    CloudHost(
                        node_id=node_id,
                        region_id=region.id,
                        region_name=region.name,
                        zone_id=instance.zone_id or region.zone_id,
                        instance_id=instance.instance_id,
                        ssh_ip=public_ips[0],
                        p2p_ip=public_ips[0],
                        private_ip=private_ips[0] if private_ips else "",
                    )
                )
                node_id += 1
        return hosts

    def _campaign_instance_groups(self, campaign_id):
        campaign_id = _campaign_id(campaign_id)

        def get_region(region):
            return self._api(region.id).describe_instances(tags=self._tags(campaign_id))

        return parallel_map(
            "describe campaign instances",
            self.settings.regions,
            get_region,
            key=lambda region: region.id,
            max_workers=self.settings.runtime.max_parallelism,
        )

    def hosts(self, campaign_id):
        groups = self._campaign_instance_groups(campaign_id)
        hosts = []
        for region, instances in zip(self.settings.regions, groups):
            instances = sorted(instances, key=lambda item: item.instance_id or "")
            for instance in instances:
                public_ips = list(
                    getattr(
                        getattr(instance, "public_ip_address", None),
                        "ip_address",
                        None,
                    )
                    or []
                )
                vpc = getattr(instance, "vpc_attributes", None)
                private_ips = list(
                    getattr(getattr(vpc, "private_ip_address", None), "ip_address", None)
                    or []
                )
                if not public_ips:
                    continue
                hosts.append(
                    CloudHost(
                        node_id=len(hosts),
                        region_id=region.id,
                        region_name=region.name,
                        zone_id=instance.zone_id or region.zone_id,
                        instance_id=instance.instance_id,
                        ssh_ip=public_ips[0],
                        p2p_ip=public_ips[0],
                        private_ip=private_ips[0] if private_ips else "",
                    )
                )
        return hosts

    def configure_peer_rules(self, campaign_id, hosts, authorize):
        campaign_id = _campaign_id(campaign_id)
        security_groups = {
            region.id: region.security_group_id for region in self.settings.regions
        }

        def configure(host):
            api = self._api(host.region_id)
            method = api.authorize_peer if authorize else api.revoke_peer
            for peer in hosts:
                if peer.ssh_ip == host.ssh_ip:
                    continue
                method(
                    security_groups[host.region_id],
                    peer.ssh_ip,
                    self.settings.p2p_port,
                    campaign_id,
                )

        return parallel_map(
            "authorize P2P rules" if authorize else "revoke P2P rules",
            hosts,
            configure,
            key=lambda host: f"node{host.node_id}@{host.region_id}",
            max_workers=self.settings.runtime.max_parallelism,
        )

    def terminate_campaign(self, campaign_id):
        campaign_id = _campaign_id(campaign_id)
        groups = self._campaign_instance_groups(campaign_id)
        hosts = []
        ids_by_region = {region.id: [] for region in self.settings.regions}
        for region, instances in zip(self.settings.regions, groups):
            for instance in instances:
                ids_by_region[region.id].append(instance.instance_id)
                public_ips = list(
                    getattr(
                        getattr(instance, "public_ip_address", None),
                        "ip_address",
                        None,
                    )
                    or []
                )
                if public_ips:
                    hosts.append(
                        CloudHost(
                            node_id=len(hosts),
                            region_id=region.id,
                            region_name=region.name,
                            zone_id=instance.zone_id or region.zone_id,
                            instance_id=instance.instance_id,
                            ssh_ip=public_ips[0],
                            p2p_ip=public_ips[0],
                        )
                    )
        if hosts:
            try:
                self.configure_peer_rules(campaign_id, hosts, authorize=False)
            except ParallelStageError as error:
                Print.warn(f"Failed to revoke some P2P rules before release: {error}")

        return self._delete_exact(ids_by_region, ignore_errors=False)

    def _delete_exact(self, ids_by_region, ignore_errors):
        targets = [
            (region_id, ids)
            for region_id, ids in ids_by_region.items()
            if ids
        ]

        def delete(target):
            region_id, ids = target
            self._api(region_id).delete_instances(ids)
            return {"region_id": region_id, "instance_ids": list(ids)}

        try:
            return parallel_map(
                "parallel ECS release",
                targets,
                delete,
                key=lambda target: target[0],
                max_workers=self.settings.runtime.max_parallelism,
            )
        except ParallelStageError:
            if ignore_errors:
                return []
            raise

    def stop_campaign(self, campaign_id):
        campaign_id = _campaign_id(campaign_id)
        hosts = self.hosts(campaign_id)
        if hosts:
            try:
                self.configure_peer_rules(campaign_id, hosts, authorize=False)
            except ParallelStageError as error:
                Print.warn(f"Failed to revoke some P2P rules before stop: {error}")
        return self._change_power(campaign_id, start=False)

    def start_campaign(self, campaign_id):
        campaign_id = _campaign_id(campaign_id)
        groups = self._campaign_instance_groups(campaign_id)
        ids_by_region = {
            region.id: [instance.instance_id for instance in instances]
            for region, instances in zip(self.settings.regions, groups)
            if instances
        }
        changes = self._change_power(campaign_id, start=True, groups=groups)
        hosts = self._wait_for_hosts(campaign_id, ids_by_region, timeout_seconds=600)
        self.configure_peer_rules(campaign_id, hosts, authorize=True)
        return {"changes": changes, "hosts": [host.to_dict() for host in hosts]}

    def _change_power(self, campaign_id, start, groups=None):
        campaign_id = _campaign_id(campaign_id)
        if groups is None:
            groups = self._campaign_instance_groups(campaign_id)
        group_by_region = {
            region.id: instances
            for region, instances in zip(self.settings.regions, groups)
        }

        def change(region):
            instances = group_by_region[region.id]
            desired_status = "Stopped" if start else "Running"
            ids = [
                instance.instance_id
                for instance in instances
                if instance.status == desired_status
            ]
            method = (
                self._api(region.id).start_instances
                if start
                else self._api(region.id).stop_instances
            )
            method(ids)
            return {"region_id": region.id, "instance_ids": ids}

        return parallel_map(
            "parallel ECS start" if start else "parallel ECS economical stop",
            self.settings.regions,
            change,
            key=lambda region: region.id,
            max_workers=self.settings.runtime.max_parallelism,
        )
